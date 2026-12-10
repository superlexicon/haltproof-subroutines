//! # SwarmMesh v3.2 (`swarm_mesh.wasm`)
//!
//! Ultra-High-Resolution Widescreen (`2400 x 1440`) Left-to-Right Autonomous 1–16 Drone Subnet
//! Coordination, True Fog-of-War Multi-Square Compound Targets (1–8 Targets), Non-Overlapping
//! Sub-Cell Deconfliction, Multi-Drone Split Area Search & Post-Action Recon BDA Halt-Free Subroutine.
//!
//! Core Mechanics:
//! 1. **True Fog-of-War Placement & Multi-Square Polyomino Footprints:**
//!    - At launch, each present target's exact ground-truth center `(actual_x, actual_y)` inside its
//!      error radius `R` AND its 90-degree orientation `rotation (0..3)` are generated on-chain from
//!      unpredictable block/keccak entropy.
//!    - Each of the 8 target classes spans **4 or 5 connected `24x24` grid squares** forming distinct
//!      shapes (`T`-array, `L`-command complex, `1x4` convoy, `+` jammer cross, `2x2` depot,
//!      `Z` armor echelon, `U` casemate bunker, `H` airpad).
//!    - Neither the drones nor `getMissionView` know `(actual_x, actual_y)` or the multi-square
//!      orientation until a searching drone's sensor physically comes within range of one of the
//!      target's sub-squares!
//! 2. **Non-Overlapping Sub-Component Coordination (`assigned_subcell` & `engaged_cell_mask`):**
//!    - Once a Recon drone discovers a target's multi-square picture, live Action-capable drones
//!      assigned to that target coordinate by `engage_rank (0..M-1)` to partition the target picture
//!      into distinct sub-squares (`subcell = engage_rank % cell_count`) so teammates never overlap
//!      on the same square unless `M > cell_count`!
//! 3. **Multi-Drone Split Area Search, `SwarmCommandIssued` Barrier & Surviving Recon BDA:**
//!    - `2+` Recon drones on a target split across opposite sectors (`0 deg` vs `180 deg`), wait at
//!      the live subnet barrier for `SwarmCommandIssued`, execute deconflicted sub-cell actions, and
//!      hand off to surviving Recon-capable drones for post-action BDA overflight passes.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::crypto::keccak256_host;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const MAX_DRONES: usize = 16;
pub const MAX_TARGETS: usize = 8;
pub const COORD_X_MAX: u16 = 2400;
pub const COORD_Y_MAX: u16 = 1440;
pub const SENSOR_RADIUS: u16 = 44;
pub const RECON_SENSOR_RADIUS: u16 = 56;
pub const RECON_SEARCH_SPEED: u16 = 118;
pub const TARGET_CELL_SIZE: i32 = 36;
pub const NUM_TARGET_TYPES: u8 = 8;

// Mission lifecycle phases
pub const PHASE_NONE: u8 = 0;
pub const PHASE_INGRESS_AND_SEARCH: u8 = 1;
pub const PHASE_COMMAND_ISSUED: u8 = 2;
pub const PHASE_BDA_SWEEP: u8 = 3;
pub const PHASE_MISSION_COMPLETE: u8 = 4;
pub const PHASE_QUORUM_LOST: u8 = 5;

// Drone structural classes (1..=4)
pub const CLASS_VALIDATOR: u8 = 1; // BFT Validator (is_validator = 1)
pub const CLASS_REPEATER: u8 = 2;  // Always Non-Validator (is_validator = 0)
pub const CLASS_DECOY: u8 = 3;     // Always Non-Validator (is_validator = 0)
pub const CLASS_EXPENDABLE: u8 = 4;// Single-use pod — Always Non-Validator (is_validator = 0)

// Validator capability modes
pub const CAP_NONE: u8 = 0;
pub const CAP_RECON_ONLY: u8 = 1;
pub const CAP_ENGAGE_ONLY: u8 = 2;
pub const CAP_RECON_AND_ENGAGE: u8 = 3;

// Moving formations
pub const FORM_V_WEDGE: u8 = 0;
pub const FORM_LINE_ABREAST: u8 = 1;
pub const FORM_DIAMOND: u8 = 2;
pub const FORM_ECHELON: u8 = 3;

// Per-drone operational states
pub const DRONE_UNUSED: u8 = 0;
pub const DRONE_TRANSIT_FORMATION: u8 = 1;
pub const DRONE_SEARCHING_RADIUS: u8 = 2;
pub const DRONE_STANDOFF_LOITER: u8 = 3;
pub const DRONE_READY_TARGET_LOCKED: u8 = 4;
pub const DRONE_READY_AREA_EXHAUSTED: u8 = 5;
pub const DRONE_COMMENCED_ACTION: u8 = 6;
pub const DRONE_EXPENDED_DONE: u8 = 7;
pub const DRONE_BDA_OVERFLIGHT: u8 = 8;
pub const DRONE_BDA_COMPLETE: u8 = 9;
pub const DRONE_DISCONNECTED: u8 = 10;
pub const DRONE_REALLOCATING_TRANSIT: u8 = 11;

// Per-target states
pub const TGT_UNUSED: u8 = 0;
pub const TGT_INTEL_PENDING: u8 = 1;
pub const TGT_SEARCHING_AREA: u8 = 2;
pub const TGT_IDENTIFIED_LOCKED: u8 = 3;
pub const TGT_NOT_FOUND_EXHAUSTED: u8 = 4;
pub const TGT_ENGAGED_AWAITING_BDA: u8 = 5;
pub const TGT_BDA_ASSESSED: u8 = 6;

// Battle Damage Assessment (BDA) classification grades
pub const BDA_PENDING: u8 = 0;
pub const BDA_LIGHT_DAMAGE: u8 = 1;
pub const BDA_CRITICAL_DAMAGE: u8 = 2;
pub const BDA_DESTROYED: u8 = 3;
pub const BDA_TARGET_ABSENT: u8 = 4;
pub const BDA_UNVERIFIED_NO_RECON: u8 = 5;

// Pre-launch intel presence modes:
// Note: Whenever a target is present (`0`, `1`, or `2`) and `error_radius > 0`, its exact position
// `(actual_x, actual_y)` AND its multi-square `rotation (0..3)` are ALWAYS randomized inside the
// error disk via block/keccak entropy so drones NEVER know where it is until sensor contact!
pub const HINT_PRESENT_UNKNOWN_POS: u8 = 0;
pub const HINT_PRESENT_INNER_DRIFT: u8 = 1;
pub const HINT_PRESENT_OUTER_DRIFT: u8 = 2;
pub const HINT_VACATED_ABSENT: u8 = 3;

const KEY_META: &[u8] = b"swm32:meta";
const KEY_GLOBAL: &[u8] = b"swm32:global";

// On-chain HFS events
pub const EV_SWARM_LAUNCHED: [u8; 32] =
    event_topic("SwarmLaunched(address,uint64,uint64,uint64)");
pub const EV_SEARCH_PROGRESS: [u8; 32] =
    event_topic("TargetSearchProgress(address,uint64,uint64,uint64,uint64)");
pub const EV_DRONE_READY: [u8; 32] =
    event_topic("DroneReadyConfirmed(address,uint64,uint64,uint64)");
pub const EV_SWARM_COMMAND_ISSUED: [u8; 32] =
    event_topic("SwarmCommandIssued(address,uint64,uint64,uint64,uint64)");
pub const EV_SWARM_ACTION_EXECUTED: [u8; 32] =
    event_topic("SwarmActionExecuted(address,uint64,uint64,uint64)");
pub const EV_TARGET_BDA_ASSESSED: [u8; 32] =
    event_topic("TargetBdaAssessed(address,uint64,uint64,uint64,uint64,uint64)");
pub const EV_SUBNET_HELP_REQUESTED: [u8; 32] =
    event_topic("SubnetHelpRequested(address,uint64,uint64,uint64,uint64,uint64)");
pub const EV_SUBNET_REALLOCATED: [u8; 32] =
    event_topic("SubnetDroneReallocated(address,uint64,uint64,uint64,uint64,uint64)");

const SEL_ID_OWNER: [u8; 4] = selector("owner()");
const SEL_ID_IS_DEVICE: [u8; 4] = selector("isOwnerDevice(address)");
const SEL_ID_IS_AUTH: [u8; 4] = selector("isAuthorized(address)");

// 16 polar sub-sector unit offsets (scaled by 100) covering a target's circular error disk:
// Sectors 0..11 = 12 outer ring clock bearings (every 30 deg starting at 0 deg East, counter-clockwise);
// Sectors 12..15 = 4 inner ring quadrants (~36% radius: NE, NW, SW, SE).
const SECTOR_OFFSETS_16: [(i16, i16); 16] = [
    (82, 0),    // 0:   0 deg (E)
    (71, -41),  // 1:  30 deg (ENE)
    (41, -71),  // 2:  60 deg (NNE)
    (0, -82),   // 3:  90 deg (N)
    (-41, -71), // 4: 120 deg (NNW)
    (-71, -41), // 5: 150 deg (WNW)
    (-82, 0),   // 6: 180 deg (W)
    (-71, 41),  // 7: 210 deg (WSW)
    (-41, 71),  // 8: 240 deg (SSW)
    (0, 82),    // 9: 270 deg (S)
    (41, 71),   // 10: 300 deg (SSE)
    (71, 41),   // 11: 330 deg (ESE)
    (28, -28),  // 12: Inner NE
    (-28, -28), // 13: Inner NW
    (-28, 28),  // 14: Inner SW
    (28, 28),   // 15: Inner SE
];

// 24 fine unit bearings (every 15 deg, scaled by 100) for unpredictable continuous placement inside `error_radius`
const UNIT_BEARINGS_24: [(i16, i16); 24] = [
    (100, 0),
    (97, -26),
    (87, -50),
    (71, -71),
    (50, -87),
    (26, -97),
    (0, -100),
    (-26, -97),
    (-50, -87),
    (-71, -71),
    (-87, -50),
    (-97, -26),
    (-100, 0),
    (-97, 26),
    (-87, 50),
    (-71, 71),
    (-50, 87),
    (-26, 97),
    (0, 100),
    (26, 97),
    (50, 87),
    (71, 71),
    (87, 50),
    (97, 26),
];

// Target structural hardness by type (1..=8):
const TARGET_HARDNESS: [u8; 9] = [50, 45, 50, 52, 42, 38, 68, 82, 58];

// Odd coprime strides modulo 16 so `0..unit_count` (`1..=6`) map to guaranteed distinct polar sectors across the target zone
const DISPERSED_STRIDES: [usize; 8] = [3, 5, 7, 9, 11, 13, 5, 11];

#[inline]
pub fn drone_initial_ammo(class_code: u8, capability: u8) -> u8 {
    if class_code == CLASS_VALIDATOR {
        if capability == CAP_ENGAGE_ONLY {
            3
        } else if capability == CAP_RECON_AND_ENGAGE {
            2
        } else {
            0
        }
    } else if class_code == CLASS_EXPENDABLE {
        1
    } else {
        0
    }
}

#[inline]
pub fn target_unit_sector_idx(tg: &TargetRecord, cell_idx: usize) -> usize {
    let seed = tg.unit_seed as usize;
    let start = seed & 15;
    let stride = DISPERSED_STRIDES[(seed >> 4) & 7];
    (start + (cell_idx % 6) * stride) & 15
}

pub fn target_subcell_world_pos(
    tg: &TargetRecord,
    cell_idx: usize,
    ao_xmin: u16,
    ao_ymin: u16,
    ao_xmax: u16,
    ao_ymax: u16,
) -> (u16, u16) {
    let cnt = (tg.unit_count.max(1).min(6)) as usize;
    let c = cell_idx % cnt;
    let sec = target_unit_sector_idx(tg, c);
    let (ox, oy) = SECTOR_OFFSETS_16[sec];
    let r = tg.error_radius as i32;
    let base_wx = (tg.lk_x as i32) + (ox as i32 * r) / 100;
    let base_wy = (tg.lk_y as i32) + (oy as i32 * r) / 100;

    // Organic local offset (`12..20` units) inside the sector so dispersed units sit naturally within `RECON_SENSOR_RADIUS (56)`
    let seed = tg.unit_seed as usize;
    let b_idx = ((seed >> 7) + c * 7 + (tg.rotation as usize) * 3) % 24;
    let (ux, uy) = UNIT_BEARINGS_24[b_idx];
    let jitter_r: i32 = 12 + (((seed >> 11) + c * 5) % 9) as i32;
    let wx = base_wx + ((ux as i32) * jitter_r) / 100;
    let wy = base_wy + ((uy as i32) * jitter_r) / 100;

    let pad_x = ao_xmin.saturating_add(44).min(ao_xmax / 2);
    let max_x = ao_xmax.saturating_sub(44).max(pad_x + 1);
    let pad_y = ao_ymin.saturating_add(44).min(ao_ymax / 2);
    let max_y = ao_ymax.saturating_sub(44).max(pad_y + 1);
    (clamp_u16(wx, pad_x, max_x), clamp_u16(wy, pad_y, max_y))
}

#[derive(Clone, Copy)]
pub struct DroneRecord {
    pub class_code: u8,
    pub is_validator: u8,
    pub capability: u8,
    pub status: u8,
    pub assigned_target: u8,
    pub origin_target: u8,    // Initial subnet/target `0..7` at launch (detects cross-subnet reallocation)
    pub slot_in_group: u8,
    pub recon_rank: u8,       // 0..K-1 among recon drones on `assigned_target`
    pub recon_team_size: u8,  // K total recon drones on `assigned_target`
    pub assigned_subcell: u8, // 0..5 non-overlapping target unit square (0xFF until target is discovered!)
    pub ammo: u8,             // Remaining onboard munitions (0..=3)
    pub x: u16,
    pub y: u16,
    pub prev_x: u16,
    pub prev_y: u16,
    pub goal_x: u16,
    pub goal_y: u16,
    pub battery: u8,
    pub search_pct: u8,
    pub connected: u8,
}

#[derive(Clone, Copy)]
pub struct TargetRecord {
    pub target_type: u8,
    pub state: u8,
    pub lk_x: u16,
    pub lk_y: u16,
    pub error_radius: u16,
    pub recon_quota: u8,
    pub engage_quota: u8,
    pub searched_pct: u8,
    pub sector_mask: u16,
    pub actual_present: u8,
    pub unit_count: u8,        // Randomized `1..=6` enemy units inside the target area (`0` if vacated)
    pub actual_x: u16,
    pub actual_y: u16,
    pub rotation: u8,          // 0..3 hidden 90-deg orientation of multi-unit footprint
    pub engaged_cell_mask: u8, // bitmask of distinct units (0..5) struck during synchronized action
    pub hits_applied: u8,
    pub pending_damage_pct: u8,
    pub bda_grade: u8,
    pub bda_damage_pct: u8,
    pub bda_confidence_pct: u8,
    pub bda_assessor_drone: u8,
    pub help_requested: u8,    // Extra drones/ammo requested from peer subnets (`0` if self-sufficient)
    pub help_received: u8,     // Reinforcement drones automatically reallocated from peer subnets
    pub donated_count: u8,     // Surplus drones automatically reallocated to peer subnets
    pub discovered_unit_mask: u8, // Bitmask (`0..5`) of dispersed units uncovered progressively during sweep
    pub unit_seed: u16,        // Hidden per-target sector-dispersion seed
}

#[derive(Clone, Copy)]
pub struct SwarmMission {
    pub phase: u8,
    pub step_num: u8,
    pub ao_x_min: u16,
    pub ao_y_min: u16,
    pub ao_x_max: u16,
    pub ao_y_max: u16,
    pub formation: u8,
    pub separation: u16,
    pub drone_count: u8,
    pub target_count: u8,
    pub mission_id: u32,
    pub command_issued_step: u16,
    pub drones: [DroneRecord; MAX_DRONES],
    pub targets: [TargetRecord; MAX_TARGETS],
}

// Storage layout size:
// Header: 24 bytes
// Drones: 16 * 26 = 416 bytes
// Targets: 8 * 33 = 264 bytes
// Total = 704 bytes
const STORAGE_BYTES: usize = 704;

// getMissionView layout size:
// Header: 36 bytes
// Drones: 16 * 25 = 400 bytes
// Targets: 8 * 53 = 424 bytes
// Total = 860 bytes
pub const VIEW_BYTES: usize = 860;

impl SwarmMission {
    pub fn empty() -> Self {
        let zd = DroneRecord {
            class_code: 0,
            is_validator: 0,
            capability: 0,
            status: DRONE_UNUSED,
            assigned_target: 0xFF,
            origin_target: 0xFF,
            slot_in_group: 0,
            recon_rank: 0,
            recon_team_size: 1,
            assigned_subcell: 0xFF,
            ammo: 0,
            x: 0,
            y: 0,
            prev_x: 0,
            prev_y: 0,
            goal_x: 0,
            goal_y: 0,
            battery: 0,
            search_pct: 0,
            connected: 0,
        };
        let zt = TargetRecord {
            target_type: 0,
            state: TGT_UNUSED,
            lk_x: 1680,
            lk_y: 720,
            error_radius: 0,
            recon_quota: 1,
            engage_quota: 1,
            searched_pct: 0,
            sector_mask: 0,
            actual_present: 0,
            unit_count: 0,
            actual_x: 1680,
            actual_y: 720,
            rotation: 0,
            engaged_cell_mask: 0,
            hits_applied: 0,
            pending_damage_pct: 0,
            bda_grade: BDA_PENDING,
            bda_damage_pct: 0,
            bda_confidence_pct: 0,
            bda_assessor_drone: 0xFF,
            help_requested: 0,
            help_received: 0,
            donated_count: 0,
            discovered_unit_mask: 0,
            unit_seed: 0,
        };
        Self {
            phase: PHASE_NONE,
            step_num: 0,
            ao_x_min: 40,
            ao_y_min: 40,
            ao_x_max: 2360,
            ao_y_max: 1400,
            formation: FORM_V_WEDGE,
            separation: 88,
            drone_count: 0,
            target_count: 0,
            mission_id: 0,
            command_issued_step: 0,
            drones: [zd; MAX_DRONES],
            targets: [zt; MAX_TARGETS],
        }
    }

    pub fn to_bytes(&self) -> [u8; STORAGE_BYTES] {
        let mut b = [0u8; STORAGE_BYTES];
        b[0] = self.phase;
        b[1] = self.step_num;
        b[2..4].copy_from_slice(&self.ao_x_min.to_be_bytes());
        b[4..6].copy_from_slice(&self.ao_y_min.to_be_bytes());
        b[6..8].copy_from_slice(&self.ao_x_max.to_be_bytes());
        b[8..10].copy_from_slice(&self.ao_y_max.to_be_bytes());
        b[10] = self.formation;
        b[11..13].copy_from_slice(&self.separation.to_be_bytes());
        b[13] = self.drone_count;
        b[14] = self.target_count;
        b[16..20].copy_from_slice(&self.mission_id.to_be_bytes());
        b[20..22].copy_from_slice(&self.command_issued_step.to_be_bytes());

        let mut pos = 24usize;
        let mut i = 0usize;
        while i < MAX_DRONES {
            let d = &self.drones[i];
            b[pos] = d.class_code;
            b[pos + 1] = d.is_validator;
            b[pos + 2] = d.capability;
            b[pos + 3] = d.status;
            b[pos + 4] = d.assigned_target;
            b[pos + 5] = d.slot_in_group;
            b[pos + 6] = d.recon_rank;
            b[pos + 7] = d.recon_team_size;
            b[pos + 8..pos + 10].copy_from_slice(&d.x.to_be_bytes());
            b[pos + 10..pos + 12].copy_from_slice(&d.y.to_be_bytes());
            b[pos + 12..pos + 14].copy_from_slice(&d.prev_x.to_be_bytes());
            b[pos + 14..pos + 16].copy_from_slice(&d.prev_y.to_be_bytes());
            b[pos + 16..pos + 18].copy_from_slice(&d.goal_x.to_be_bytes());
            b[pos + 18..pos + 20].copy_from_slice(&d.goal_y.to_be_bytes());
            b[pos + 20] = d.battery;
            b[pos + 21] = d.search_pct;
            b[pos + 22] = d.connected;
            b[pos + 23] = d.assigned_subcell;
            b[pos + 24] = d.ammo;
            b[pos + 25] = d.origin_target;
            pos += 26;
            i += 1;
        }

        let mut t = 0usize;
        while t < MAX_TARGETS {
            let tg = &self.targets[t];
            b[pos] = tg.target_type;
            b[pos + 1] = tg.state;
            b[pos + 2..pos + 4].copy_from_slice(&tg.lk_x.to_be_bytes());
            b[pos + 4..pos + 6].copy_from_slice(&tg.lk_y.to_be_bytes());
            b[pos + 6..pos + 8].copy_from_slice(&tg.error_radius.to_be_bytes());
            b[pos + 8] = tg.recon_quota;
            b[pos + 9] = tg.engage_quota;
            b[pos + 10] = tg.searched_pct;
            b[pos + 11..pos + 13].copy_from_slice(&tg.sector_mask.to_be_bytes());
            b[pos + 13] = tg.actual_present;
            b[pos + 14..pos + 16].copy_from_slice(&tg.actual_x.to_be_bytes());
            b[pos + 16..pos + 18].copy_from_slice(&tg.actual_y.to_be_bytes());
            b[pos + 18] = tg.hits_applied;
            b[pos + 19] = tg.pending_damage_pct;
            b[pos + 20] = tg.bda_grade;
            b[pos + 21] = tg.bda_damage_pct;
            b[pos + 22] = tg.bda_confidence_pct;
            b[pos + 23] = tg.bda_assessor_drone;
            b[pos + 24] = tg.rotation;
            b[pos + 25] = tg.engaged_cell_mask;
            b[pos + 26] = tg.unit_count;
            b[pos + 27] = tg.help_requested;
            b[pos + 28] = tg.help_received;
            b[pos + 29] = tg.donated_count;
            b[pos + 30] = tg.discovered_unit_mask;
            b[pos + 31..pos + 33].copy_from_slice(&tg.unit_seed.to_be_bytes());
            pos += 33;
            t += 1;
        }
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < STORAGE_BYTES {
            return None;
        }
        let mut m = Self::empty();
        m.phase = b[0];
        m.step_num = b[1];
        m.ao_x_min = u16::from_be_bytes([b[2], b[3]]);
        m.ao_y_min = u16::from_be_bytes([b[4], b[5]]);
        m.ao_x_max = u16::from_be_bytes([b[6], b[7]]);
        m.ao_y_max = u16::from_be_bytes([b[8], b[9]]);
        m.formation = b[10];
        m.separation = u16::from_be_bytes([b[11], b[12]]);
        m.drone_count = b[13].min(MAX_DRONES as u8);
        m.target_count = b[14].min(MAX_TARGETS as u8);
        m.mission_id = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
        m.command_issued_step = u16::from_be_bytes([b[20], b[21]]);

        let mut pos = 24usize;
        let mut i = 0usize;
        while i < MAX_DRONES {
            m.drones[i] = DroneRecord {
                class_code: b[pos],
                is_validator: b[pos + 1],
                capability: b[pos + 2],
                status: b[pos + 3],
                assigned_target: b[pos + 4],
                slot_in_group: b[pos + 5],
                recon_rank: b[pos + 6],
                recon_team_size: b[pos + 7].max(1),
                x: u16::from_be_bytes([b[pos + 8], b[pos + 9]]),
                y: u16::from_be_bytes([b[pos + 10], b[pos + 11]]),
                prev_x: u16::from_be_bytes([b[pos + 12], b[pos + 13]]),
                prev_y: u16::from_be_bytes([b[pos + 14], b[pos + 15]]),
                goal_x: u16::from_be_bytes([b[pos + 16], b[pos + 17]]),
                goal_y: u16::from_be_bytes([b[pos + 18], b[pos + 19]]),
                battery: b[pos + 20],
                search_pct: b[pos + 21],
                connected: b[pos + 22],
                assigned_subcell: b[pos + 23],
                ammo: b[pos + 24],
                origin_target: b[pos + 25],
            };
            pos += 26;
            i += 1;
        }

        let mut t = 0usize;
        while t < MAX_TARGETS {
            let actual_present = b[pos + 13];
            let raw_units = b[pos + 26];
            m.targets[t] = TargetRecord {
                target_type: b[pos],
                state: b[pos + 1],
                lk_x: u16::from_be_bytes([b[pos + 2], b[pos + 3]]),
                lk_y: u16::from_be_bytes([b[pos + 4], b[pos + 5]]),
                error_radius: u16::from_be_bytes([b[pos + 6], b[pos + 7]]),
                recon_quota: b[pos + 8],
                engage_quota: b[pos + 9],
                searched_pct: b[pos + 10],
                sector_mask: u16::from_be_bytes([b[pos + 11], b[pos + 12]]),
                actual_present,
                unit_count: if actual_present == 0 {
                    0
                } else {
                    raw_units.max(1).min(6)
                },
                actual_x: u16::from_be_bytes([b[pos + 14], b[pos + 15]]),
                actual_y: u16::from_be_bytes([b[pos + 16], b[pos + 17]]),
                hits_applied: b[pos + 18],
                pending_damage_pct: b[pos + 19],
                bda_grade: b[pos + 20],
                bda_damage_pct: b[pos + 21],
                bda_confidence_pct: b[pos + 22],
                bda_assessor_drone: b[pos + 23],
                rotation: b[pos + 24],
                engaged_cell_mask: b[pos + 25],
                help_requested: b[pos + 27],
                help_received: b[pos + 28],
                donated_count: b[pos + 29],
                discovered_unit_mask: b[pos + 30],
                unit_seed: u16::from_be_bytes([b[pos + 31], b[pos + 32]]),
            };
            pos += 33;
            t += 1;
        }
        Some(m)
    }

    pub fn validator_counts(&self) -> (u8, u8) {
        let mut tot = 0u8;
        let mut live = 0u8;
        let mut i = 0usize;
        while i < (self.drone_count as usize) {
            if self.drones[i].is_validator == 1 {
                tot += 1;
                if self.drones[i].connected == 1 && self.drones[i].status != DRONE_DISCONNECTED {
                    live += 1;
                }
            }
            i += 1;
        }
        (tot, live)
    }

    pub fn non_validator_counts(&self) -> (u8, u8) {
        let mut tot = 0u8;
        let mut live = 0u8;
        let mut i = 0usize;
        while i < (self.drone_count as usize) {
            if self.drones[i].is_validator == 0 {
                tot += 1;
                if self.drones[i].connected == 1 && self.drones[i].status != DRONE_DISCONNECTED {
                    live += 1;
                }
            }
            i += 1;
        }
        (tot, live)
    }

    pub fn barrier_progress(&self) -> (u8, u8) {
        let mut live = 0u8;
        let mut ready = 0u8;
        let mut i = 0usize;
        while i < (self.drone_count as usize) {
            let d = &self.drones[i];
            if d.connected == 1
                && d.status != DRONE_DISCONNECTED
                && d.class_code != CLASS_REPEATER
                && (d.assigned_target as usize) < (self.target_count as usize)
            {
                live += 1;
                if d.status == DRONE_READY_TARGET_LOCKED
                    || d.status == DRONE_READY_AREA_EXHAUSTED
                    || d.status == DRONE_COMMENCED_ACTION
                    || d.status == DRONE_EXPENDED_DONE
                    || d.status == DRONE_BDA_OVERFLIGHT
                    || d.status == DRONE_BDA_COMPLETE
                {
                    ready += 1;
                }
            }
            i += 1;
        }
        (live, ready)
    }

    pub fn target_masks(&self) -> (u8, u8) {
        let mut acq = 0u8;
        let mut miss = 0u8;
        let mut t = 0usize;
        while t < (self.target_count as usize) {
            let st = self.targets[t].state;
            if st == TGT_IDENTIFIED_LOCKED
                || st == TGT_ENGAGED_AWAITING_BDA
                || st == TGT_BDA_ASSESSED
            {
                acq |= 1 << t;
            } else if st == TGT_NOT_FOUND_EXHAUSTED {
                miss |= 1 << t;
            }
            t += 1;
        }
        (acq, miss)
    }
}

#[inline]
fn clamp_u16(val: i32, lo: u16, hi: u16) -> u16 {
    if val < (lo as i32) {
        lo
    } else if val > (hi as i32) {
        hi
    } else {
        val as u16
    }
}

#[inline]
fn dist_sq(x1: u16, y1: u16, x2: u16, y2: u16) -> u32 {
    let dx = (x1 as i32) - (x2 as i32);
    let dy = (y1 as i32) - (y2 as i32);
    ((dx * dx) + (dy * dy)) as u32
}

fn isqrt_u32(n: u32) -> u32 {
    if n == 0 {
        return 0;
    }
    let mut lo = 1u32;
    let mut hi = 4096u32;
    let mut ans = 1u32;
    let mut iter = 0u8;
    while lo <= hi && iter < 15 {
        let mid = (lo + hi) / 2;
        if mid * mid <= n {
            ans = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
        iter += 1;
    }
    ans
}

#[inline]
pub fn drone_can_recon(d: &DroneRecord) -> bool {
    if d.class_code == CLASS_VALIDATOR {
        d.capability == CAP_RECON_ONLY || d.capability == CAP_RECON_AND_ENGAGE
    } else {
        d.class_code == CLASS_DECOY
    }
}

#[inline]
pub fn drone_can_bda_recon(d: &DroneRecord) -> bool {
    d.connected == 1
        && d.status != DRONE_DISCONNECTED
        && d.status != DRONE_EXPENDED_DONE
        && drone_can_recon(d)
}

#[inline]
pub fn drone_can_engage(d: &DroneRecord) -> bool {
    if d.class_code == CLASS_VALIDATOR {
        d.capability == CAP_ENGAGE_ONLY || d.capability == CAP_RECON_AND_ENGAGE
    } else {
        d.class_code == CLASS_EXPENDABLE
    }
}

/// Left-to-Right (`+X` Eastward Forward) Moving Formation Offsets:
/// - Lead element at `(0, 0)`
/// - Wingmen trail behind in `-X` and fan out laterally in `±Y`.
fn formation_offset(formation: u8, slot: u8, sep: u16) -> (i32, i32) {
    let s = (sep.max(32).min(240)) as i32;
    let idx = slot as i32;
    if idx == 0 {
        return (0, 0);
    }
    let side = if (idx & 1) == 1 { -1 } else { 1 };
    let rank = (idx + 1) / 2;
    match formation {
        FORM_LINE_ABREAST => (0, side * rank * s),
        FORM_DIAMOND => match idx % 4 {
            1 => (-s, -s),
            2 => (-s, s),
            3 => (-2 * s, 0),
            _ => (s, 0),
        },
        FORM_ECHELON => (-rank * s, rank * s),
        _ => (-rank * s, side * rank * s),
    }
}

#[inline]
fn outer_start_sector(recon_rank: usize, team_size: usize) -> usize {
    let k = team_size.max(1);
    // 1 drone: enters at sector 6 (`180 deg` West, facing Left Home Base);
    // 2+ drones: symmetric North/South pincer starting at sector 3 (`90 deg` North) & sector 9 (`270 deg` South).
    let base = if k == 1 { 6 } else { 3 };
    (base + ((recon_rank % k) * 12) / k) % 12
}

fn move_toward_ao(
    x: u16,
    y: u16,
    gx: u16,
    gy: u16,
    speed: u16,
    ao_xmin: u16,
    ao_ymin: u16,
    ao_xmax: u16,
    ao_ymax: u16,
) -> (u16, u16) {
    let dx = (gx as i32) - (x as i32);
    let dy = (gy as i32) - (y as i32);
    let d2 = ((dx * dx) + (dy * dy)) as u32;
    let spd = speed as u32;
    if d2 <= spd * spd {
        return (
            clamp_u16(gx as i32, ao_xmin, ao_xmax),
            clamp_u16(gy as i32, ao_ymin, ao_ymax),
        );
    }
    let dist = isqrt_u32(d2).max(1) as i32;
    let step_x = (dx * (speed as i32)) / dist;
    let step_y = (dy * (speed as i32)) / dist;
    (
        clamp_u16((x as i32) + step_x, ao_xmin, ao_xmax),
        clamp_u16((y as i32) + step_y, ao_ymin, ao_ymax),
    )
}

pub fn target_sector_point(m: &SwarmMission, t_idx: usize, sec_idx: usize) -> (u16, u16) {
    let tg = &m.targets[t_idx];
    let (ox, oy) = SECTOR_OFFSETS_16[sec_idx % 16];
    let r = tg.error_radius as i32;
    let px = (tg.lk_x as i32) + (ox as i32 * r) / 100;
    let py = (tg.lk_y as i32) + (oy as i32 * r) / 100;
    (
        clamp_u16(px, m.ao_x_min, m.ao_x_max),
        clamp_u16(py, m.ao_y_min, m.ao_y_max),
    )
}

fn pick_split_search_sector(
    mask_swept: u16,
    inflight_claimed: u16,
    recon_rank: u8,
    recon_team_size: u8,
) -> usize {
    let k = (recon_team_size.max(1)) as usize;
    let r = (recon_rank as usize) % k;

    let outer_start = outer_start_sector(r, k);
    let inner_start = 12 + (r * 4) / k;

    let mut step = 0usize;
    while step < 12 {
        let sec = (outer_start + step) % 12;
        let bit = 1u16 << sec;
        if (mask_swept & bit) == 0 && (inflight_claimed & bit) == 0 {
            return sec;
        }
        step += 1;
    }

    let mut istep = 0usize;
    while istep < 4 {
        let sec = 12 + ((inner_start - 12 + istep) % 4);
        let bit = 1u16 << sec;
        if (mask_swept & bit) == 0 && (inflight_claimed & bit) == 0 {
            return sec;
        }
        istep += 1;
    }

    let mut any = 0usize;
    while any < 16 {
        let sec = (outer_start + any) % 16;
        if (mask_swept & (1u16 << sec)) == 0 {
            return sec;
        }
        any += 1;
    }
    99
}

/// Assigns non-overlapping target units (`0 .. unit_count - 1`) across all live Action-capable drones
/// currently allocated to identified target `t_idx`.
fn assign_deconflicted_subcells_for_target(m: &mut SwarmMission, t_idx: usize) {
    if t_idx >= (m.target_count as usize) {
        return;
    }
    let cell_cnt = m.targets[t_idx].unit_count.max(1).min(6);
    let mut engage_rank = 0u8;
    let mut i = 0usize;
    while i < (m.drone_count as usize) {
        if m.drones[i].connected == 1
            && m.drones[i].status != DRONE_DISCONNECTED
            && m.drones[i].assigned_target == (t_idx as u8)
        {
            if drone_can_engage(&m.drones[i]) && m.drones[i].ammo > 0 {
                m.drones[i].assigned_subcell = engage_rank % cell_cnt;
                engage_rank = engage_rank.saturating_add(1);
            } else {
                m.drones[i].assigned_subcell = 0xFF;
            }
        }
        i += 1;
    }
}

fn mix_target_seed(entropy: &[u8; 32], t: usize, mission_id: u32) -> [u8; 8] {
    let base_off = (t * 4) % 25;
    let w = u64::from_be_bytes([
        entropy[base_off],
        entropy[base_off + 1],
        entropy[base_off + 2],
        entropy[base_off + 3],
        entropy[(base_off + 7) % 32],
        entropy[(base_off + 13) % 32],
        entropy[(base_off + 19) % 32],
        entropy[(base_off + 29) % 32],
    ]);
    let mut z = w
        .wrapping_add(((t as u64) + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_add((mission_id as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (z ^ (z >> 31)).to_be_bytes()
}

/// Exact 2-column Home Base bay coordinates matching `getHomeBaseLayout` in the web client
/// so drones begin their mission directly from their 2-column Home Base bays without jumping!
pub fn home_base_bay_coords(
    ao_xmin: u16,
    ao_ymin: u16,
    ao_xmax: u16,
    ao_ymax: u16,
    drone_idx: usize,
    total_drones: usize,
) -> (u16, u16) {
    let n = total_drones.max(1).min(MAX_DRONES);
    let cols: i32 = if n <= 5 { 1 } else { 2 };
    let base_x: i32 = if ao_xmax > ao_xmin + 460 {
        if cols == 1 {
            (ao_xmin as i32) + 118
        } else {
            (ao_xmin as i32) + 178
        }
    } else {
        (ao_xmin as i32) + ((ao_xmax - ao_xmin) as i32) / 6
    };
    let base_y: i32 = ((ao_ymin as i32) + (ao_ymax as i32)) / 2;
    let rows: i32 = ((n as i32) + cols - 1) / cols;
    let avail_span_y: i32 = (((ao_ymax - ao_ymin) as i32) - 160).max(320);
    let cap_step: i32 = if rows <= 6 { 110 } else { 96 };
    let row_step: i32 = cap_step.min(avail_span_y / rows.max(1));
    let col_step: i32 = if cols == 1 { 0 } else { 96 };
    let quad_gap: i32 = if cols == 2 && rows == 6 { 34 } else { 0 };
    let total_span_y: i32 = (rows - 1) * row_step + if quad_gap > 0 { 2 * quad_gap } else { 0 };
    let y_start: i32 = base_y - (total_span_y / 2);

    let idx = drone_idx.min(n - 1) as i32;
    let col = if cols == 1 { 0 } else { idx % 2 };
    let row = if cols == 1 { idx } else { idx / 2 };
    let extra_quad_y = if quad_gap > 0 { (row / 2) * quad_gap } else { 0 };
    let cx = if cols == 1 {
        base_x
    } else {
        base_x - (col_step / 2) + col * col_step
    };
    let cy_lo = ao_ymin.saturating_add(56);
    let cy_hi = ao_ymax.saturating_sub(56).max(cy_lo);
    (
        clamp_u16(cx, ao_xmin.saturating_add(16), ao_xmax.saturating_sub(16)),
        clamp_u16(y_start + row * row_step + extra_quad_y, cy_lo, cy_hi),
    )
}

pub fn configure_and_launch_mission(
    m: &mut SwarmMission,
    cfg: &[u8],
    entropy: &[u8; 32],
    next_mission_id: u32,
) -> Result<(), i32> {
    if cfg.len() < 20 {
        return Err(-3);
    }
    let ao_xmin = u16::from_be_bytes([cfg[0], cfg[1]]).min(1800);
    let ao_ymin = u16::from_be_bytes([cfg[2], cfg[3]]).min(1080);
    let ao_xmax = u16::from_be_bytes([cfg[4], cfg[5]])
        .max(ao_xmin + 360)
        .min(COORD_X_MAX);
    let ao_ymax = u16::from_be_bytes([cfg[6], cfg[7]])
        .max(ao_ymin + 260)
        .min(COORD_Y_MAX);
    let formation = cfg[8].min(3);
    let separation = u16::from_be_bytes([cfg[9], cfg[10]]).max(32).min(240);
    let drone_cnt = cfg[11];
    let target_cnt = cfg[12];

    if drone_cnt == 0 || (drone_cnt as usize) > MAX_DRONES {
        return Err(-20);
    }
    if target_cnt == 0 || (target_cnt as usize) > MAX_TARGETS {
        return Err(-21);
    }
    let needed_len = 20 + (drone_cnt as usize) * 2 + (target_cnt as usize) * 10;
    if cfg.len() < needed_len {
        return Err(-3);
    }

    *m = SwarmMission::empty();
    m.phase = PHASE_INGRESS_AND_SEARCH;
    m.step_num = 0;
    m.ao_x_min = ao_xmin;
    m.ao_y_min = ao_ymin;
    m.ao_x_max = ao_xmax;
    m.ao_y_max = ao_ymax;
    m.formation = formation;
    m.separation = separation;
    m.drone_count = drone_cnt;
    m.target_count = target_cnt;
    m.mission_id = next_mission_id;
    m.command_issued_step = 0;

    // Left-to-Right Theater Orientation: Home Base on the LEFT edge, vertically centered!
    let base_x = if ao_xmax > ao_xmin + 460 {
        if drone_cnt <= 5 {
            ao_xmin + 118
        } else {
            ao_xmin + 178
        }
    } else {
        ao_xmin + (ao_xmax - ao_xmin) / 6
    };
    let base_y = (ao_ymin + ao_ymax) / 2;

    // 1. Parse 1..=8 target records & hide ground-truth `(actual_x, actual_y)` + `rotation` inside `err_r`!
    let t_base = 20 + (drone_cnt as usize) * 2;
    let mut t = 0usize;
    while t < (target_cnt as usize) {
        let off = t_base + t * 10;
        let t_type = cfg[off].max(1).min(NUM_TARGET_TYPES);
        let lk_x = clamp_u16(
            u16::from_be_bytes([cfg[off + 1], cfg[off + 2]]) as i32,
            ao_xmin + 64,
            ao_xmax - 64,
        );
        let lk_y = clamp_u16(
            u16::from_be_bytes([cfg[off + 3], cfg[off + 4]]) as i32,
            ao_ymin + 64,
            ao_ymax - 64,
        );
        // Enforce a minimum uncertainty radius of 36 so exact coordinates are always discovered by sensors
        let err_r = u16::from_be_bytes([cfg[off + 5], cfg[off + 6]])
            .max(36)
            .min(420);
        let rec_q = cfg[off + 7].max(1).min(MAX_DRONES as u8);
        let eng_q = cfg[off + 8].max(1).min(MAX_DRONES as u8);
        let hint = cfg[off + 9].min(3);

        let sb = mix_target_seed(entropy, t, next_mission_id);
        let e1 = sb[1];
        let rotation = e1 & 0x03;
        let u_seed = u16::from_be_bytes([sb[6], sb[7]]) ^ ((next_mission_id as u16).wrapping_mul(257));

        let (act_present, unit_cnt) = if hint == HINT_VACATED_ABSENT {
            (0u8, 0u8)
        } else {
            let mut u_cnt = 1 + ((u16::from_be_bytes([sb[3], sb[4]]) as usize) % 6) as u8;
            // Single duplicate remix across multi-target missions keeps every target in `1..=6` while reducing identical pairs
            let mut prev_t = 0usize;
            while prev_t < t {
                if m.targets[prev_t].actual_present == 1 && m.targets[prev_t].unit_count == u_cnt {
                    u_cnt = 1 + ((u16::from_be_bytes([sb[5], sb[6]]) as usize) % 6) as u8;
                    break;
                }
                prev_t += 1;
            }
            (1u8, u_cnt)
        };

        m.targets[t] = TargetRecord {
            target_type: t_type,
            state: TGT_INTEL_PENDING,
            lk_x,
            lk_y,
            error_radius: err_r,
            recon_quota: rec_q,
            engage_quota: eng_q,
            searched_pct: 0,
            sector_mask: 0,
            actual_present: act_present,
            unit_count: unit_cnt,
            actual_x: if act_present == 0 { 0xFFFFu16 } else { lk_x },
            actual_y: if act_present == 0 { 0xFFFFu16 } else { lk_y },
            rotation,
            engaged_cell_mask: 0,
            hits_applied: 0,
            pending_damage_pct: 0,
            bda_grade: if act_present == 0 {
                BDA_TARGET_ABSENT
            } else {
                BDA_PENDING
            },
            bda_damage_pct: 0,
            bda_confidence_pct: 0,
            bda_assessor_drone: 0xFF,
            help_requested: 0,
            help_received: 0,
            donated_count: 0,
            discovered_unit_mask: 0,
            unit_seed: u_seed,
        };

        if act_present == 1 && unit_cnt > 0 {
            let mut sum_x: u32 = 0;
            let mut sum_y: u32 = 0;
            let mut c = 0usize;
            while c < (unit_cnt as usize) {
                let (ux, uy) =
                    target_subcell_world_pos(&m.targets[t], c, ao_xmin, ao_ymin, ao_xmax, ao_ymax);
                sum_x += ux as u32;
                sum_y += uy as u32;
                c += 1;
            }
            m.targets[t].actual_x = (sum_x / (unit_cnt as u32)) as u16;
            m.targets[t].actual_y = (sum_y / (unit_cnt as u32)) as u16;
        }
        t += 1;
    }

    // Order targets nearest-first from launch base (using Last Known Intel coordinates ONLY!)
    let mut ordered_targets = [0usize, 1, 2, 3, 4, 5, 6, 7];
    let mut a = 0usize;
    while a < (target_cnt as usize) {
        let mut b = a + 1;
        while b < (target_cnt as usize) {
            let da = dist_sq(
                base_x,
                base_y,
                m.targets[ordered_targets[a]].lk_x,
                m.targets[ordered_targets[a]].lk_y,
            );
            let db = dist_sq(
                base_x,
                base_y,
                m.targets[ordered_targets[b]].lk_x,
                m.targets[ordered_targets[b]].lk_y,
            );
            if db < da {
                let tmp = ordered_targets[a];
                ordered_targets[a] = ordered_targets[b];
                ordered_targets[b] = tmp;
            }
            b += 1;
        }
        a += 1;
    }

    let mut rem_recon = [0u8; MAX_TARGETS];
    let mut rem_engage = [0u8; MAX_TARGETS];
    let mut group_counts = [0u8; MAX_TARGETS];
    let mut recon_counts = [0u8; MAX_TARGETS];
    t = 0;
    while t < (target_cnt as usize) {
        rem_recon[t] = m.targets[t].recon_quota;
        rem_engage[t] = m.targets[t].engage_quota;
        t += 1;
    }

    // Pre-reserve target quotas for any drones with an explicit Subnet assignment (`1..=target_cnt` in upper nibble of `cfg[20 + i*2 + 1]`)
    let mut p_idx = 0usize;
    while p_idx < (drone_cnt as usize) {
        let p_cls = match cfg[20 + p_idx * 2] {
            CLASS_VALIDATOR | CLASS_REPEATER | CLASS_DECOY | CLASS_EXPENDABLE => cfg[20 + p_idx * 2],
            _ => CLASS_VALIDATOR,
        };
        let p_byte = cfg[20 + p_idx * 2 + 1];
        let p_sub = (p_byte >> 4) & 0x0F;
        let p_cap = if p_cls == CLASS_VALIDATOR {
            match p_byte & 0x0F {
                CAP_RECON_ONLY | CAP_ENGAGE_ONLY | CAP_RECON_AND_ENGAGE => p_byte & 0x0F,
                _ => CAP_RECON_AND_ENGAGE,
            }
        } else {
            CAP_NONE
        };
        if p_sub >= 1 && (p_sub as usize) <= (target_cnt as usize) && p_cls != CLASS_REPEATER {
            let ti = (p_sub - 1) as usize;
            let p_rec = if p_cls == CLASS_VALIDATOR {
                p_cap == CAP_RECON_ONLY || p_cap == CAP_RECON_AND_ENGAGE
            } else {
                p_cls == CLASS_DECOY
            };
            let p_eng = if p_cls == CLASS_VALIDATOR {
                p_cap == CAP_ENGAGE_ONLY || p_cap == CAP_RECON_AND_ENGAGE
            } else {
                p_cls == CLASS_EXPENDABLE
            };
            if p_rec && rem_recon[ti] > 0 {
                rem_recon[ti] -= 1;
            }
            if p_eng && rem_engage[ti] > 0 {
                rem_engage[ti] -= 1;
            }
        }
        p_idx += 1;
    }

    // 2. Parse 1..=16 drones & enforce Validator / Non-Validator + optional explicit Subnet assignment (`1..=target_cnt`)
    let mut repeater_idx = 0u8;
    let mut i = 0usize;
    while i < (drone_cnt as usize) {
        let raw_class = cfg[20 + i * 2];
        let raw_cap_byte = cfg[20 + i * 2 + 1];
        let raw_cap = raw_cap_byte & 0x0F;
        let subnet_pref = (raw_cap_byte >> 4) & 0x0F;

        let class_code = match raw_class {
            CLASS_VALIDATOR | CLASS_REPEATER | CLASS_DECOY | CLASS_EXPENDABLE => raw_class,
            _ => CLASS_VALIDATOR,
        };
        let is_validator = if class_code == CLASS_VALIDATOR { 1u8 } else { 0u8 };
        let capability = if class_code == CLASS_VALIDATOR {
            match raw_cap {
                CAP_RECON_ONLY | CAP_ENGAGE_ONLY | CAP_RECON_AND_ENGAGE => raw_cap,
                _ => CAP_RECON_AND_ENGAGE,
            }
        } else {
            CAP_NONE
        };

        let (bay_x, bay_y) =
            home_base_bay_coords(ao_xmin, ao_ymin, ao_xmax, ao_ymax, i, drone_cnt as usize);

        let mut d = DroneRecord {
            class_code,
            is_validator,
            capability,
            status: DRONE_TRANSIT_FORMATION,
            assigned_target: 0xFF,
            origin_target: 0xFF,
            slot_in_group: 0,
            recon_rank: 0,
            recon_team_size: 1,
            assigned_subcell: 0xFF, // Unknown until Recon discovers the target's randomized 1..=6 units!
            ammo: drone_initial_ammo(class_code, capability),
            x: bay_x,
            y: bay_y,
            prev_x: bay_x,
            prev_y: bay_y,
            goal_x: bay_x,
            goal_y: bay_y,
            battery: 100,
            search_pct: 0,
            connected: 1,
        };

        let has_explicit_subnet =
            subnet_pref >= 1 && (subnet_pref as usize) <= (target_cnt as usize);

        if class_code == CLASS_REPEATER && !has_explicit_subnet {
            // Mid-West Relay Corridor (~38% across AO width) bridging Left Home Base and Right Target Theater!
            let span_x = (ao_xmax - ao_xmin) as i32;
            let rx = clamp_u16(
                (ao_xmin as i32) + (span_x * 38) / 100,
                ao_xmin + 60,
                ao_xmax - 60,
            );
            let ry_off = if repeater_idx == 0 {
                0
            } else {
                let side = if (repeater_idx & 1) == 1 { -1 } else { 1 };
                let rank = ((repeater_idx as i32) + 1) / 2;
                side * rank * (separation as i32 * 3)
            };
            let ry = clamp_u16((base_y as i32) + ry_off, ao_ymin + 60, ao_ymax - 60);
            d.goal_x = rx;
            d.goal_y = ry;
            repeater_idx += 1;
        } else if class_code == CLASS_REPEATER && has_explicit_subnet {
            let chosen_t = (subnet_pref - 1) as usize;
            let slot = group_counts[chosen_t];
            group_counts[chosen_t] = group_counts[chosen_t].saturating_add(1);
            d.assigned_target = chosen_t as u8;
            d.slot_in_group = slot;
            let rx = clamp_u16(
                (m.targets[chosen_t].lk_x as i32) - (m.targets[chosen_t].error_radius as i32) - 84,
                ao_xmin + 60,
                ao_xmax - 60,
            );
            let ry = clamp_u16(m.targets[chosen_t].lk_y as i32, ao_ymin + 60, ao_ymax - 60);
            d.goal_x = rx;
            d.goal_y = ry;
        } else {
            let can_rec = drone_can_recon(&d);
            let can_eng = drone_can_engage(&d);
            let mut chosen_t: usize = ordered_targets[0];

            if has_explicit_subnet {
                chosen_t = (subnet_pref - 1) as usize;
            } else {
                let mut matched = false;
                if can_rec {
                    let mut k = 0usize;
                    while k < (target_cnt as usize) {
                        let ti = ordered_targets[k];
                        if rem_recon[ti] > 0 {
                            chosen_t = ti;
                            matched = true;
                            break;
                        }
                        k += 1;
                    }
                }
                if !matched && can_eng {
                    let mut k = 0usize;
                    while k < (target_cnt as usize) {
                        let ti = ordered_targets[k];
                        if rem_engage[ti] > 0 {
                            chosen_t = ti;
                            matched = true;
                            break;
                        }
                        k += 1;
                    }
                }
                if !matched {
                    chosen_t = ordered_targets[i % (target_cnt as usize)];
                }

                if can_rec && rem_recon[chosen_t] > 0 {
                    rem_recon[chosen_t] -= 1;
                }
                if can_eng && rem_engage[chosen_t] > 0 {
                    rem_engage[chosen_t] -= 1;
                }
            }

            let slot = group_counts[chosen_t];
            group_counts[chosen_t] = group_counts[chosen_t].saturating_add(1);
            d.assigned_target = chosen_t as u8;
            d.slot_in_group = slot;

            if can_rec {
                d.recon_rank = recon_counts[chosen_t];
                recon_counts[chosen_t] = recon_counts[chosen_t].saturating_add(1);
            }

            let (fx, fy) = formation_offset(formation, slot, separation);
            // Keep `d.x/d.y/d.prev_x/d.prev_y` at the drone's 2-column Home Base bay `(bay_x, bay_y)`!
            // Steer strictly toward Last Known Intel `(lk_x, lk_y)` — zero knowledge of `actual_x, actual_y`!
            d.goal_x = clamp_u16((m.targets[chosen_t].lk_x as i32) + fx, ao_xmin, ao_xmax);
            d.goal_y = clamp_u16((m.targets[chosen_t].lk_y as i32) + fy, ao_ymin, ao_ymax);
        }

        d.origin_target = d.assigned_target;
        m.drones[i] = d;
        i += 1;
    }

    // Second pass: stamp `recon_team_size` & split entry goals around `(lk_x, lk_y)`
    i = 0;
    while i < (drone_cnt as usize) {
        let ti = m.drones[i].assigned_target as usize;
        if ti < (target_cnt as usize) {
            let r_cnt = recon_counts[ti].max(1);
            m.drones[i].recon_team_size = r_cnt;
            if m.targets[ti].error_radius > SENSOR_RADIUS && drone_can_recon(&m.drones[i]) {
                let entry_sec = outer_start_sector(m.drones[i].recon_rank as usize, r_cnt as usize);
                let (sx, sy) = target_sector_point(m, ti, entry_sec);
                m.drones[i].goal_x = sx;
                m.drones[i].goal_y = sy;
            }
        }
        i += 1;
    }

    Ok(())
}

#[derive(Clone, Copy)]
pub struct HelpRequestNotice {
    pub target_idx: u8,
    pub unit_count: u8,
    pub attack_drones: u8,
    pub deficit_needed: u8,
}

#[derive(Clone, Copy)]
pub struct ReallocNotice {
    pub drone_idx: u8,
    pub from_target: u8,
    pub to_target: u8,
    pub ammo: u8,
}

pub struct StepTickResult {
    pub command_issued: bool,
    pub updated_targets: u8,
    pub bda_assessed: u8,
    pub help_count: u8,
    pub help_notices: [HelpRequestNotice; MAX_TARGETS],
    pub realloc_count: u8,
    pub realloc_notices: [ReallocNotice; MAX_DRONES],
}

impl StepTickResult {
    fn empty() -> Self {
        Self {
            command_issued: false,
            updated_targets: 0,
            bda_assessed: 0,
            help_count: 0,
            help_notices: [HelpRequestNotice {
                target_idx: 0,
                unit_count: 0,
                attack_drones: 0,
                deficit_needed: 0,
            }; MAX_TARGETS],
            realloc_count: 0,
            realloc_notices: [ReallocNotice {
                drone_idx: 0,
                from_target: 0,
                to_target: 0,
                ammo: 0,
            }; MAX_DRONES],
        }
    }
}

/// Returns `(attack_drones_with_ammo, total_ammo, recon_drones)` among live connected drones on subnet `t_idx`.
fn subnet_force_stats(m: &SwarmMission, t_idx: usize) -> (u8, u8, u8) {
    let mut atk = 0u8;
    let mut ammo = 0u8;
    let mut rec = 0u8;
    let mut i = 0usize;
    while i < (m.drone_count as usize) {
        let d = &m.drones[i];
        if d.connected == 1
            && d.status != DRONE_DISCONNECTED
            && d.assigned_target == (t_idx as u8)
        {
            if drone_can_engage(d) && d.ammo > 0 {
                atk = atk.saturating_add(1);
            }
            ammo = ammo.saturating_add(d.ammo);
            if drone_can_recon(d) {
                rec = rec.saturating_add(1);
            }
        }
        i += 1;
    }
    (atk, ammo, rec)
}

/// Subnet-to-Subnet Coordination Engine:
/// 1. Any subnet whose Recon just discovered `unit_count > min(attack_drones, total_ammo)` broadcasts a
///    Cross-Subnet Help Request (`SubnetHelpRequested`).
/// 2. Any other subnet that has ALREADY surveyed its target area (`TGT_IDENTIFIED_LOCKED` or `TGT_NOT_FOUND_EXHAUSTED`)
///    and has MORE attack drones AND MORE ammo than its own target units automatically reallocates surplus
///    drone(s) (`SubnetDroneReallocated`) to reinforce the requesting subnet!
fn coordinate_cross_subnet_reallocation(m: &mut SwarmMission, res: &mut StepTickResult) {
    let t_cnt = m.target_count as usize;
    if t_cnt < 2 {
        return;
    }

    // Pass A: Broadcast newly discovered subnet deficits
    let mut t = 0usize;
    while t < t_cnt {
        if m.targets[t].state == TGT_IDENTIFIED_LOCKED {
            let (atk, ammo, _) = subnet_force_stats(m, t);
            let eff_cap = atk.min(ammo);
            let units = m.targets[t].unit_count;
            if units > eff_cap && m.targets[t].help_requested == 0 {
                let deficit = units - eff_cap;
                m.targets[t].help_requested = deficit;
                if (res.help_count as usize) < MAX_TARGETS {
                    res.help_notices[res.help_count as usize] = HelpRequestNotice {
                        target_idx: t as u8,
                        unit_count: units,
                        attack_drones: atk,
                        deficit_needed: deficit,
                    };
                    res.help_count += 1;
                }
            }
        }
        t += 1;
    }

    // Pass B: Automatically reallocate surplus drones from surveyed donor subnets to needy subnets
    let mut guard = 0usize;
    while guard < MAX_DRONES {
        guard += 1;

        // Pick an identified subnet that still has fewer attack drones or less ammo than enemy units
        let mut req_t: usize = 99;
        let mut best_deficit: u8 = 0;
        let mut rt = 0usize;
        while rt < t_cnt {
            if m.targets[rt].state == TGT_IDENTIFIED_LOCKED {
                let (atk, ammo, _) = subnet_force_stats(m, rt);
                let cap = atk.min(ammo);
                let units = m.targets[rt].unit_count;
                if units > cap {
                    let def = units - cap;
                    if def > best_deficit {
                        best_deficit = def;
                        req_t = rt;
                    }
                }
            }
            rt += 1;
        }
        if req_t >= t_cnt {
            break;
        }

        let req_ax = m.targets[req_t].actual_x;
        let req_ay = m.targets[req_t].actual_y;

        // Search all surveyed donor subnets for the closest surplus attack-capable drone
        let mut best_donor_t: usize = 99;
        let mut best_drone_i: usize = 99;
        let mut best_d2: u32 = u32::MAX;

        let mut dt = 0usize;
        while dt < t_cnt {
            if dt != req_t
                && (m.targets[dt].state == TGT_IDENTIFIED_LOCKED
                    || m.targets[dt].state == TGT_NOT_FOUND_EXHAUSTED)
            {
                let req_units_don = if m.targets[dt].state == TGT_NOT_FOUND_EXHAUSTED {
                    0u8
                } else {
                    m.targets[dt].unit_count
                };
                let (don_atk, don_ammo, don_rec) = subnet_force_stats(m, dt);

                if don_atk > req_units_don && don_ammo > req_units_don {
                    // Scan reverse so surplus wingmen peel off while lead drones keep donor subcells locked
                    let mut di_rev = m.drone_count as usize;
                    while di_rev > 0 {
                        di_rev -= 1;
                        let d = &m.drones[di_rev];
                        if d.connected == 1
                            && d.status != DRONE_DISCONNECTED
                            && d.assigned_target == (dt as u8)
                            && drone_can_engage(d)
                            && d.ammo > 0
                        {
                            let after_atk = don_atk.saturating_sub(1);
                            let after_ammo = don_ammo.saturating_sub(d.ammo);
                            let keeps_recon_for_bda =
                                req_units_don == 0 || !drone_can_recon(d) || don_rec > 1;
                            if after_atk >= req_units_don
                                && after_ammo >= req_units_don
                                && keeps_recon_for_bda
                            {
                                let d2 = dist_sq(d.x, d.y, req_ax, req_ay);
                                if d2 < best_d2 {
                                    best_d2 = d2;
                                    best_donor_t = dt;
                                    best_drone_i = di_rev;
                                }
                                break;
                            }
                        }
                    }
                }
            }
            dt += 1;
        }

        if best_drone_i >= (m.drone_count as usize) || best_donor_t >= t_cnt {
            break;
        }

        let carried_ammo = m.drones[best_drone_i].ammo;
        m.drones[best_drone_i].assigned_target = req_t as u8;
        m.drones[best_drone_i].status = DRONE_REALLOCATING_TRANSIT;
        m.targets[best_donor_t].donated_count =
            m.targets[best_donor_t].donated_count.saturating_add(1);
        m.targets[req_t].help_received = m.targets[req_t].help_received.saturating_add(1);

        assign_deconflicted_subcells_for_target(m, best_donor_t);
        assign_deconflicted_subcells_for_target(m, req_t);

        if m.drones[best_drone_i].assigned_subcell < 8 {
            let (cx, cy) = target_subcell_world_pos(
                &m.targets[req_t],
                m.drones[best_drone_i].assigned_subcell as usize,
                m.ao_x_min,
                m.ao_y_min,
                m.ao_x_max,
                m.ao_y_max,
            );
            m.drones[best_drone_i].goal_x = cx;
            m.drones[best_drone_i].goal_y = cy;
        } else {
            m.drones[best_drone_i].goal_x = req_ax;
            m.drones[best_drone_i].goal_y = req_ay;
        }

        if (res.realloc_count as usize) < MAX_DRONES {
            res.realloc_notices[res.realloc_count as usize] = ReallocNotice {
                drone_idx: best_drone_i as u8,
                from_target: best_donor_t as u8,
                to_target: req_t as u8,
                ammo: carried_ammo,
            };
            res.realloc_count += 1;
        }
    }
}

pub fn step_mission_tick(m: &mut SwarmMission) -> Result<StepTickResult, i32> {
    let mut out_res = StepTickResult::empty();
    if m.phase == PHASE_BDA_SWEEP {
        out_res.bda_assessed = step_bda_overflight_tick(m);
        return Ok(out_res);
    }
    if m.phase != PHASE_INGRESS_AND_SEARCH {
        return Err(-15);
    }

    let (v_tot, v_live) = m.validator_counts();
    if v_tot >= 3 && (v_live as u16) * 3 <= (v_tot as u16) * 2 && v_live < 2 {
        m.phase = PHASE_QUORUM_LOST;
        return Ok(out_res);
    }

    m.step_num = m.step_num.saturating_add(1);
    let mut updated_targets_mask: u8 = 0;

    let mut live_recon_per_t = [0u8; MAX_TARGETS];
    let mut idx = 0usize;
    while idx < (m.drone_count as usize) {
        if m.drones[idx].connected == 1
            && m.drones[idx].status != DRONE_DISCONNECTED
            && (m.drones[idx].assigned_target as usize) < (m.target_count as usize)
            && drone_can_recon(&m.drones[idx])
        {
            let ti = m.drones[idx].assigned_target as usize;
            m.drones[idx].recon_rank = live_recon_per_t[ti];
            live_recon_per_t[ti] = live_recon_per_t[ti].saturating_add(1);
        }
        idx += 1;
    }
    // Fallback searcher ranking if a custom subnet has 0 Recon-capable drones
    let mut fallback_search_per_t = [0u8; MAX_TARGETS];
    idx = 0;
    while idx < (m.drone_count as usize) {
        let ti = m.drones[idx].assigned_target as usize;
        if m.drones[idx].connected == 1
            && m.drones[idx].status != DRONE_DISCONNECTED
            && m.drones[idx].class_code != CLASS_REPEATER
            && ti < (m.target_count as usize)
            && live_recon_per_t[ti] == 0
        {
            m.drones[idx].recon_rank = fallback_search_per_t[ti];
            fallback_search_per_t[ti] = fallback_search_per_t[ti].saturating_add(1);
        }
        idx += 1;
    }
    idx = 0;
    while idx < (m.drone_count as usize) {
        let ti = m.drones[idx].assigned_target as usize;
        if ti < (m.target_count as usize) {
            let team = if live_recon_per_t[ti] > 0 {
                live_recon_per_t[ti]
            } else {
                fallback_search_per_t[ti]
            };
            m.drones[idx].recon_team_size = team.max(1);
        }
        idx += 1;
    }

    // Refresh deconflicted sub-cell assignments on any ALREADY-identified targets
    let mut t_pre = 0usize;
    while t_pre < (m.target_count as usize) {
        if m.targets[t_pre].state == TGT_IDENTIFIED_LOCKED {
            assign_deconflicted_subcells_for_target(m, t_pre);
        }
        t_pre += 1;
    }

    let mut inflight_claimed = [0u16; MAX_TARGETS];

    let mut i = 0usize;
    while i < (m.drone_count as usize) {
        m.drones[i].prev_x = m.drones[i].x;
        m.drones[i].prev_y = m.drones[i].y;

        if m.drones[i].connected == 0 || m.drones[i].status == DRONE_DISCONNECTED {
            m.drones[i].status = DRONE_DISCONNECTED;
            i += 1;
            continue;
        }

        m.drones[i].battery = m.drones[i].battery.saturating_sub(1);
        if m.drones[i].battery == 0 {
            m.drones[i].connected = 0;
            m.drones[i].status = DRONE_DISCONNECTED;
            i += 1;
            continue;
        }

        if m.drones[i].class_code == CLASS_REPEATER {
            let (nx, ny) = move_toward_ao(
                m.drones[i].x,
                m.drones[i].y,
                m.drones[i].goal_x,
                m.drones[i].goal_y,
                220,
                m.ao_x_min,
                m.ao_y_min,
                m.ao_x_max,
                m.ao_y_max,
            );
            m.drones[i].x = nx;
            m.drones[i].y = ny;
            i += 1;
            continue;
        }

        let t_idx = m.drones[i].assigned_target as usize;
        if t_idx >= (m.target_count as usize) {
            i += 1;
            continue;
        }

        let t_state = m.targets[t_idx].state;
        let lk_x = m.targets[t_idx].lk_x;
        let lk_y = m.targets[t_idx].lk_y;
        let err_r = m.targets[t_idx].error_radius;
        let slot = m.drones[i].slot_in_group;
        let can_rec = drone_can_recon(&m.drones[i]);
        let can_eng = drone_can_engage(&m.drones[i]);

        // Once Recon has discovered the target (`TGT_IDENTIFIED_LOCKED`), Action drones maneuver onto
        // their OWN deconflicted sub-square (`assigned_subcell`), while Recon-Only drones hold observation standoff!
        if t_state == TGT_IDENTIFIED_LOCKED {
            let (sub_gx, sub_gy, hold_gx, hold_gy) = if can_eng && m.drones[i].assigned_subcell < 8 {
                let (cx, cy) = target_subcell_world_pos(
                    &m.targets[t_idx],
                    m.drones[i].assigned_subcell as usize,
                    m.ao_x_min,
                    m.ao_y_min,
                    m.ao_x_max,
                    m.ao_y_max,
                );
                // Hold slightly offset from the assigned sub-square prior to synchronized action!
                let ang = ((m.drones[i].assigned_subcell as usize) * 5) % 24;
                let (ux, uy) = UNIT_BEARINGS_24[ang];
                let hx = clamp_u16((cx as i32) + ((ux as i32) * 44) / 100, m.ao_x_min, m.ao_x_max);
                let hy = clamp_u16((cy as i32) + ((uy as i32) * 44) / 100, m.ao_y_min, m.ao_y_max);
                (cx, cy, hx, hy)
            } else {
                let ax = m.targets[t_idx].actual_x;
                let ay = m.targets[t_idx].actual_y;
                let (fx, fy) = formation_offset(m.formation, slot.saturating_add(1), m.separation);
                let hx = clamp_u16((ax as i32) + fx, m.ao_x_min, m.ao_x_max);
                let hy = clamp_u16((ay as i32) + fy, m.ao_y_min, m.ao_y_max);
                (ax, ay, hx, hy)
            };

            let spd = if m.drones[i].status == DRONE_REALLOCATING_TRANSIT {
                325
            } else {
                265
            };
            let (nx, ny) = move_toward_ao(
                m.drones[i].x,
                m.drones[i].y,
                hold_gx,
                hold_gy,
                spd,
                m.ao_x_min,
                m.ao_y_min,
                m.ao_x_max,
                m.ao_y_max,
            );
            m.drones[i].x = nx;
            m.drones[i].y = ny;
            m.drones[i].goal_x = sub_gx;
            m.drones[i].goal_y = sub_gy;
            let lock_r2: u32 = if m.drones[i].status == DRONE_REALLOCATING_TRANSIT {
                145 * 145
            } else {
                115 * 115
            };
            if dist_sq(nx, ny, hold_gx, hold_gy) <= lock_r2 {
                m.drones[i].status = DRONE_READY_TARGET_LOCKED;
            }
            i += 1;
            continue;
        }

        if t_state == TGT_NOT_FOUND_EXHAUSTED {
            m.drones[i].status = DRONE_READY_AREA_EXHAUSTED;
            i += 1;
            continue;
        }

        // Blind Pre-Discovery Phase: Drones ONLY know `(lk_x, lk_y, err_r)` — zero knowledge of `(actual_x, actual_y)`!
        let has_live_recon_teammate = live_recon_per_t[t_idx] > 0;
        if !can_rec && has_live_recon_teammate && err_r > SENSOR_RADIUS {
            // Hold Western Standoff (`-X`, Home-Base side) outside the unsearched error disk!
            let stand_off_x = clamp_u16(
                (lk_x as i32) - (err_r as i32) - 68,
                m.ao_x_min + 40,
                m.ao_x_max - 40,
            );
            let stand_off_y = clamp_u16(
                (lk_y as i32) + ((slot as i32 % 3) - 1) * (m.separation as i32),
                m.ao_y_min + 40,
                m.ao_y_max - 40,
            );
            let (nx, ny) = move_toward_ao(
                m.drones[i].x,
                m.drones[i].y,
                stand_off_x,
                stand_off_y,
                245,
                m.ao_x_min,
                m.ao_y_min,
                m.ao_x_max,
                m.ao_y_max,
            );
            m.drones[i].x = nx;
            m.drones[i].y = ny;
            m.drones[i].goal_x = stand_off_x;
            m.drones[i].goal_y = stand_off_y;
            if dist_sq(nx, ny, stand_off_x, stand_off_y) <= 95 * 95 {
                m.drones[i].status = DRONE_STANDOFF_LOITER;
            }
            i += 1;
            continue;
        }

        let is_active_searcher = can_rec || live_recon_per_t[t_idx] == 0;
        if m.drones[i].status == DRONE_TRANSIT_FORMATION {
            let (entry_gx, entry_gy) = if err_r > RECON_SENSOR_RADIUS && is_active_searcher {
                let entry_sec = outer_start_sector(
                    m.drones[i].recon_rank as usize,
                    m.drones[i].recon_team_size as usize,
                );
                if m.drones[i].recon_team_size >= 2 {
                    inflight_claimed[t_idx] |= 1u16 << entry_sec;
                }
                target_sector_point(m, t_idx, entry_sec)
            } else {
                (lk_x, lk_y)
            };

            let (nx, ny) = move_toward_ao(
                m.drones[i].x,
                m.drones[i].y,
                entry_gx,
                entry_gy,
                260,
                m.ao_x_min,
                m.ao_y_min,
                m.ao_x_max,
                m.ao_y_max,
            );
            m.drones[i].x = nx;
            m.drones[i].y = ny;
            m.drones[i].goal_x = entry_gx;
            m.drones[i].goal_y = entry_gy;

            // Transition to sweep speed (`RECON_SEARCH_SPEED = 118`) once arriving at the assigned entry sector!
            if dist_sq(nx, ny, entry_gx, entry_gy) <= 68 * 68 {
                m.drones[i].status = DRONE_SEARCHING_RADIUS;
                if m.targets[t_idx].state == TGT_INTEL_PENDING {
                    m.targets[t_idx].state = TGT_SEARCHING_AREA;
                }
            }
        } else if m.drones[i].status == DRONE_SEARCHING_RADIUS
            || m.drones[i].status == DRONE_STANDOFF_LOITER
        {
            m.drones[i].status = DRONE_SEARCHING_RADIUS;
            let chosen_sec = pick_split_search_sector(
                m.targets[t_idx].sector_mask,
                inflight_claimed[t_idx],
                m.drones[i].recon_rank,
                m.drones[i].recon_team_size,
            );

            if chosen_sec < 16 {
                inflight_claimed[t_idx] |= 1u16 << chosen_sec;

                let (sx, sy) = target_sector_point(m, t_idx, chosen_sec);
                let (nx, ny) = move_toward_ao(
                    m.drones[i].x,
                    m.drones[i].y,
                    sx,
                    sy,
                    RECON_SEARCH_SPEED,
                    m.ao_x_min,
                    m.ao_y_min,
                    m.ao_x_max,
                    m.ao_y_max,
                );
                m.drones[i].x = nx;
                m.drones[i].y = ny;
                m.drones[i].goal_x = sx;
                m.drones[i].goal_y = sy;
            }
        }

        // Sensor physics check (`56m` compact Recon footprint): sweep polar checkpoints & progressively
        // uncover dispersed enemy units as each drone's sensor passes over them!
        let cur_x = m.drones[i].x;
        let cur_y = m.drones[i].y;
        let eff_sensor: u16 = if can_rec {
            RECON_SENSOR_RADIUS // 56 units (~53% smaller than previous 120!)
        } else {
            48
        };
        let sweep_r2 = (eff_sensor as u32) * (eff_sensor as u32);

        if err_r <= eff_sensor && dist_sq(cur_x, cur_y, lk_x, lk_y) <= sweep_r2 {
            m.targets[t_idx].sector_mask = 0xFFFF;
            updated_targets_mask |= 1 << t_idx;
        } else if is_active_searcher {
            let mut check_s = 0usize;
            let mut newly_swept = 0u8;
            while check_s < 16 {
                if (m.targets[t_idx].sector_mask & (1u16 << check_s)) == 0 {
                    let (px, py) = target_sector_point(m, t_idx, check_s);
                    if dist_sq(cur_x, cur_y, px, py) <= sweep_r2 {
                        m.targets[t_idx].sector_mask |= 1u16 << check_s;
                        newly_swept += 1;
                    }
                }
                check_s += 1;
            }
            if newly_swept > 0 {
                if m.targets[t_idx].state == TGT_INTEL_PENDING {
                    m.targets[t_idx].state = TGT_SEARCHING_AREA;
                }
                m.drones[i].search_pct = m
                    .drones[i]
                    .search_pct
                    .saturating_add(newly_swept.saturating_mul(6))
                    .min(100);
                updated_targets_mask |= 1 << t_idx;
            }
        }

        // Progressively uncover individual dispersed enemy units (`0..unit_count`) as sensors sweep their sector!
        // Note: Total enemy strength is NOT locked until the subnet completes sweeping all 16 sectors (`0xFFFF`),
        // because under fog-of-war additional enemy units could still be hiding in unswept wedges!
        if m.targets[t_idx].actual_present == 1 && m.targets[t_idx].unit_count > 0 {
            let u_cnt = m.targets[t_idx].unit_count.min(6) as usize;
            let mut u = 0usize;
            while u < u_cnt {
                let bit = 1u8 << u;
                if (m.targets[t_idx].discovered_unit_mask & bit) == 0 {
                    let (ux, uy) = target_subcell_world_pos(
                        &m.targets[t_idx],
                        u,
                        m.ao_x_min,
                        m.ao_y_min,
                        m.ao_x_max,
                        m.ao_y_max,
                    );
                    let u_sec = target_unit_sector_idx(&m.targets[t_idx], u);
                    if dist_sq(cur_x, cur_y, ux, uy) <= sweep_r2
                        || (m.targets[t_idx].sector_mask & (1u16 << u_sec)) != 0
                    {
                        m.targets[t_idx].discovered_unit_mask |= bit;
                        if m.targets[t_idx].state == TGT_INTEL_PENDING {
                            m.targets[t_idx].state = TGT_SEARCHING_AREA;
                        }
                        updated_targets_mask |= 1 << t_idx;
                    }
                }
                u += 1;
            }
        }

        i += 1;
    }

    // 2. Update target `searched_pct` & confirm total enemy count (`TGT_IDENTIFIED_LOCKED`) once 100% of sectors are swept!
    let mut t = 0usize;
    while t < (m.target_count as usize) {
        let swept_bits = m.targets[t].sector_mask.count_ones() as u16;
        let pct = ((swept_bits * 100) / 16).min(100) as u8;
        if pct > m.targets[t].searched_pct {
            m.targets[t].searched_pct = pct;
            updated_targets_mask |= 1 << t;
        }

        if m.targets[t].state != TGT_IDENTIFIED_LOCKED
            && m.targets[t].state != TGT_ENGAGED_AWAITING_BDA
            && m.targets[t].state != TGT_BDA_ASSESSED
            && m.targets[t].sector_mask == 0xFFFF
        {
            m.targets[t].searched_pct = 100;
            if m.targets[t].actual_present == 1 {
                let full_mask = (1u8 << m.targets[t].unit_count.min(6)) - 1;
                m.targets[t].discovered_unit_mask = full_mask;
                m.targets[t].state = TGT_IDENTIFIED_LOCKED;
                assign_deconflicted_subcells_for_target(m, t);
                updated_targets_mask |= 1 << t;
            } else {
                m.targets[t].state = TGT_NOT_FOUND_EXHAUSTED;
                m.targets[t].bda_grade = BDA_TARGET_ABSENT;
                updated_targets_mask |= 1 << t;

                let mut d_i = 0usize;
                while d_i < (m.drone_count as usize) {
                    if m.drones[d_i].connected == 1 && m.drones[d_i].assigned_target == (t as u8) {
                        m.drones[d_i].status = DRONE_READY_AREA_EXHAUSTED;
                    }
                    d_i += 1;
                }
            }
        }

        if m.targets[t].state == TGT_IDENTIFIED_LOCKED {
            assign_deconflicted_subcells_for_target(m, t);
            let ax = m.targets[t].actual_x;
            let ay = m.targets[t].actual_y;
            let orbit_r = (m.targets[t].error_radius as u32) + 165;
            let orbit_r2 = (orbit_r * orbit_r).max(240 * 240);
            let mut d_i = 0usize;
            while d_i < (m.drone_count as usize) {
                if m.drones[d_i].connected == 1 && m.drones[d_i].assigned_target == (t as u8) {
                    if drone_can_engage(&m.drones[d_i]) && m.drones[d_i].assigned_subcell < 8 {
                        let (cx, cy) = target_subcell_world_pos(
                            &m.targets[t],
                            m.drones[d_i].assigned_subcell as usize,
                            m.ao_x_min,
                            m.ao_y_min,
                            m.ao_x_max,
                            m.ao_y_max,
                        );
                        m.drones[d_i].goal_x = cx;
                        m.drones[d_i].goal_y = cy;
                    }
                    if m.drones[d_i].status != DRONE_REALLOCATING_TRANSIT
                        && dist_sq(m.drones[d_i].x, m.drones[d_i].y, ax, ay) <= orbit_r2
                    {
                        m.drones[d_i].status = DRONE_READY_TARGET_LOCKED;
                    }
                }
                d_i += 1;
            }
        }
        t += 1;
    }

    // 2.5 Cross-Subnet Help Requests & Automatic Surplus Drone/Ammo Reallocation!
    // Runs BEFORE checking `barrier_progress` so any newly reallocated reinforcement drone flies across
    // to its new target subnet before `SwarmCommandIssued` triggers synchronized action!
    coordinate_cross_subnet_reallocation(m, &mut out_res);

    // 3. Evaluate Live Subnet Synchronization Barrier -> Emit `SwarmCommandIssued`!
    let (live_assigned, ready_assigned) = m.barrier_progress();
    if live_assigned > 0 && ready_assigned == live_assigned {
        m.phase = PHASE_COMMAND_ISSUED;
        m.command_issued_step = m.step_num as u16;
        out_res.command_issued = true;
    }
    out_res.updated_targets = updated_targets_mask;

    Ok(out_res)
}

pub fn execute_on_command_event(m: &mut SwarmMission, salt: u8) -> Result<u8, i32> {
    if m.phase != PHASE_COMMAND_ISSUED {
        return Err(-16);
    }

    // Ensure every identified target has up-to-date non-overlapping sub-cell assignments
    let mut t_prep = 0usize;
    while t_prep < (m.target_count as usize) {
        if m.targets[t_prep].state == TGT_IDENTIFIED_LOCKED {
            assign_deconflicted_subcells_for_target(m, t_prep);
        }
        t_prep += 1;
    }

    let mut hits_per_target = [0u8; MAX_TARGETS];
    let mut cell_mask_per_target = [0u8; MAX_TARGETS];

    // Pass 1: Primary synchronized strike (1 round per live attack drone on its assigned unit)
    let mut i = 0usize;
    while i < (m.drone_count as usize) {
        m.drones[i].prev_x = m.drones[i].x;
        m.drones[i].prev_y = m.drones[i].y;

        if m.drones[i].connected == 1
            && (m.drones[i].status == DRONE_READY_TARGET_LOCKED
                || m.drones[i].status == DRONE_REALLOCATING_TRANSIT)
        {
            let t_idx = m.drones[i].assigned_target as usize;
            if t_idx < (m.target_count as usize)
                && (m.targets[t_idx].state == TGT_IDENTIFIED_LOCKED
                    || m.targets[t_idx].state == TGT_ENGAGED_AWAITING_BDA)
            {
                if drone_can_engage(&m.drones[i]) && m.drones[i].ammo > 0 {
                    let cell_cnt = m.targets[t_idx].unit_count.max(1).min(6);
                    let sub_idx = if m.drones[i].assigned_subcell < cell_cnt {
                        m.drones[i].assigned_subcell
                    } else {
                        hits_per_target[t_idx] % cell_cnt
                    };
                    m.drones[i].assigned_subcell = sub_idx;
                    let (cx, cy) = target_subcell_world_pos(
                        &m.targets[t_idx],
                        sub_idx as usize,
                        m.ao_x_min,
                        m.ao_y_min,
                        m.ao_x_max,
                        m.ao_y_max,
                    );
                    m.drones[i].x = cx;
                    m.drones[i].y = cy;
                    m.drones[i].goal_x = cx;
                    m.drones[i].goal_y = cy;
                    m.drones[i].ammo = m.drones[i].ammo.saturating_sub(1);
                    hits_per_target[t_idx] = hits_per_target[t_idx].saturating_add(1);
                    cell_mask_per_target[t_idx] |= 1u8 << sub_idx;

                    if m.drones[i].class_code == CLASS_EXPENDABLE {
                        m.drones[i].status = DRONE_EXPENDED_DONE;
                    } else {
                        m.drones[i].status = DRONE_COMMENCED_ACTION;
                    }
                } else {
                    m.drones[i].status = DRONE_COMMENCED_ACTION;
                }
            }
        }
        i += 1;
    }

    // Pass 2: If a subnet still had uncovered units (e.g. peer subnets had zero surplus to donate),
    // surviving multi-round Validators expend remaining onboard ammo against uncovered units!
    let mut t_fup = 0usize;
    while t_fup < (m.target_count as usize) {
        if m.targets[t_fup].state == TGT_IDENTIFIED_LOCKED {
            let cell_cnt = m.targets[t_fup].unit_count.max(1).min(6);
            let full_mask: u8 = (1u8 << cell_cnt) - 1;
            let mut di = 0usize;
            while di < (m.drone_count as usize) && (cell_mask_per_target[t_fup] & full_mask) != full_mask {
                if m.drones[di].connected == 1
                    && m.drones[di].assigned_target == (t_fup as u8)
                    && m.drones[di].class_code != CLASS_EXPENDABLE
                    && m.drones[di].status == DRONE_COMMENCED_ACTION
                    && drone_can_engage(&m.drones[di])
                {
                    while m.drones[di].ammo > 0 && (cell_mask_per_target[t_fup] & full_mask) != full_mask {
                        let mut u = 0u8;
                        while u < cell_cnt {
                            if (cell_mask_per_target[t_fup] & (1u8 << u)) == 0 {
                                break;
                            }
                            u += 1;
                        }
                        if u < cell_cnt {
                            m.drones[di].ammo = m.drones[di].ammo.saturating_sub(1);
                            cell_mask_per_target[t_fup] |= 1u8 << u;
                            hits_per_target[t_fup] = hits_per_target[t_fup].saturating_add(1);
                        } else {
                            break;
                        }
                    }
                }
                di += 1;
            }
        }
        t_fup += 1;
    }

    let mut engaged_targets = 0u8;
    let mut any_awaiting_bda = false;
    let mut t = 0usize;
    while t < (m.target_count as usize) {
        if m.targets[t].state == TGT_IDENTIFIED_LOCKED {
            let hits = hits_per_target[t];
            let cmask = cell_mask_per_target[t];
            m.targets[t].hits_applied = hits;
            m.targets[t].engaged_cell_mask = cmask;

            if hits > 0 {
                let t_type = (m.targets[t].target_type as usize).min(8);
                let cell_cnt = (m.targets[t].unit_count.max(1).min(6) as u16).max(1);
                let unique_cells = (cmask.count_ones() as u16).max(1);
                let hardness = TARGET_HARDNESS[t_type] as u16;
                let jitter = ((salt.wrapping_add((t as u8) * 17)) % 9) as u16;

                let coverage_score = (unique_cells * 100) / cell_cnt;
                let extra_hits = (hits as u16).saturating_sub(unique_cells);
                let dmg = if unique_cells >= cell_cnt {
                    // 100% of enemy target units directly struck!
                    (94 + extra_hits * 3 + (jitter % 5)).min(100) as u8
                } else {
                    // Partial strike (subnet ran out of drones & ammo and peers had insufficient surplus)
                    let raw_power = coverage_score * 90 + extra_hits * 700 + jitter * 25;
                    (raw_power / (84 + (hardness / 4))).min(80).max(20) as u8
                };

                m.targets[t].pending_damage_pct = dmg;
                m.targets[t].state = TGT_ENGAGED_AWAITING_BDA;
                engaged_targets += 1;
                any_awaiting_bda = true;
            } else {
                m.targets[t].pending_damage_pct = 0;
                m.targets[t].state = TGT_ENGAGED_AWAITING_BDA;
                any_awaiting_bda = true;
            }
        }
        t += 1;
    }

    let mut any_surviving_recon = false;
    i = 0;
    while i < (m.drone_count as usize) {
        if drone_can_bda_recon(&m.drones[i]) {
            any_surviving_recon = true;
            m.drones[i].status = DRONE_BDA_OVERFLIGHT;
        }
        i += 1;
    }

    if !any_awaiting_bda {
        m.phase = PHASE_MISSION_COMPLETE;
    } else if !any_surviving_recon {
        t = 0;
        while t < (m.target_count as usize) {
            if m.targets[t].state == TGT_ENGAGED_AWAITING_BDA {
                m.targets[t].state = TGT_BDA_ASSESSED;
                m.targets[t].bda_grade = BDA_UNVERIFIED_NO_RECON;
                m.targets[t].bda_damage_pct = m.targets[t].pending_damage_pct;
                m.targets[t].bda_confidence_pct = 0;
                m.targets[t].bda_assessor_drone = 0xFF;
            }
            t += 1;
        }
        m.phase = PHASE_MISSION_COMPLETE;
    } else {
        m.phase = PHASE_BDA_SWEEP;
    }

    Ok(engaged_targets)
}

fn step_bda_overflight_tick(m: &mut SwarmMission) -> u8 {
    m.step_num = m.step_num.saturating_add(1);
    let mut assessed_mask: u8 = 0;

    let mut any_recon_alive = false;
    let mut i = 0usize;
    while i < (m.drone_count as usize) {
        m.drones[i].prev_x = m.drones[i].x;
        m.drones[i].prev_y = m.drones[i].y;

        if !drone_can_bda_recon(&m.drones[i]) {
            i += 1;
            continue;
        }
        any_recon_alive = true;

        let mut best_t: usize = 99;
        let mut best_d2: u32 = u32::MAX;
        let mut t = 0usize;
        while t < (m.target_count as usize) {
            if m.targets[t].state == TGT_ENGAGED_AWAITING_BDA {
                let d2 = dist_sq(
                    m.drones[i].x,
                    m.drones[i].y,
                    m.targets[t].actual_x,
                    m.targets[t].actual_y,
                );
                if d2 < best_d2 {
                    best_d2 = d2;
                    best_t = t;
                }
            }
            t += 1;
        }

        if best_t < (m.target_count as usize) {
            let ax = m.targets[best_t].actual_x;
            let ay = m.targets[best_t].actual_y;
            let (nx, ny) = move_toward_ao(
                m.drones[i].x,
                m.drones[i].y,
                ax,
                ay,
                340,
                m.ao_x_min,
                m.ao_y_min,
                m.ao_x_max,
                m.ao_y_max,
            );
            m.drones[i].x = nx;
            m.drones[i].y = ny;
            m.drones[i].goal_x = ax;
            m.drones[i].goal_y = ay;
            m.drones[i].status = DRONE_BDA_OVERFLIGHT;

            if dist_sq(nx, ny, ax, ay) <= 145 * 145 {
                let dmg = m.targets[best_t].pending_damage_pct;
                let grade = if dmg >= 82 {
                    BDA_DESTROYED
                } else if dmg >= 48 {
                    BDA_CRITICAL_DAMAGE
                } else {
                    BDA_LIGHT_DAMAGE
                };
                let conf = if m.drones[i].class_code == CLASS_VALIDATOR {
                    97u8
                } else {
                    86u8
                };
                m.targets[best_t].state = TGT_BDA_ASSESSED;
                m.targets[best_t].bda_damage_pct = dmg;
                m.targets[best_t].bda_grade = grade;
                m.targets[best_t].bda_confidence_pct = conf;
                m.targets[best_t].bda_assessor_drone = i as u8;
                assessed_mask |= 1 << best_t;
            }
        } else {
            m.drones[i].status = DRONE_BDA_COMPLETE;
        }
        i += 1;
    }

    let mut rem_awaiting = 0u8;
    let mut t = 0usize;
    while t < (m.target_count as usize) {
        if m.targets[t].state == TGT_ENGAGED_AWAITING_BDA {
            if !any_recon_alive {
                m.targets[t].state = TGT_BDA_ASSESSED;
                m.targets[t].bda_grade = BDA_UNVERIFIED_NO_RECON;
                m.targets[t].bda_damage_pct = m.targets[t].pending_damage_pct;
                m.targets[t].bda_assessor_drone = 0xFF;
                assessed_mask |= 1 << t;
            } else {
                rem_awaiting += 1;
            }
        }
        t += 1;
    }

    if rem_awaiting == 0 {
        i = 0;
        while i < (m.drone_count as usize) {
            if m.drones[i].status == DRONE_BDA_OVERFLIGHT {
                m.drones[i].status = DRONE_BDA_COMPLETE;
            }
            i += 1;
        }
        m.phase = PHASE_MISSION_COMPLETE;
    }

    assessed_mask
}

// ---------------------------------------------------------------------------
// Storage & Auth Helpers
// ---------------------------------------------------------------------------

fn mission_key(identity: &[u8; 20]) -> [u8; 28] {
    let mut k = [0u8; 28];
    k[0..8].copy_from_slice(b"sw32:ms:");
    k[8..28].copy_from_slice(identity);
    k
}

fn load_mission(identity: &[u8; 20]) -> SwarmMission {
    let key = mission_key(identity);
    let mut buf = [0u8; STORAGE_BYTES];
    let n = storage::get_into(&key, &mut buf).unwrap_or(0);
    if n >= STORAGE_BYTES {
        SwarmMission::from_bytes(&buf).unwrap_or_else(SwarmMission::empty)
    } else {
        SwarmMission::empty()
    }
}

fn save_mission(identity: &[u8; 20], m: &SwarmMission) {
    let key = mission_key(identity);
    let raw = m.to_bytes();
    storage::set(&key, &raw);
}

fn bump_global_mission_id() -> u32 {
    let mut b = [0u8; 4];
    let cur = if storage::get_into(KEY_GLOBAL, &mut b) == Some(4) {
        u32::from_be_bytes(b)
    } else {
        0
    };
    let next = cur.saturating_add(1);
    storage::set(KEY_GLOBAL, &next.to_be_bytes());
    next
}

fn read_global_mission_id() -> u32 {
    let mut b = [0u8; 4];
    if storage::get_into(KEY_GLOBAL, &mut b) == Some(4) {
        u32::from_be_bytes(b)
    } else {
        0
    }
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
    "initialize(string)"                           => handle_initialize,
    "launchMission(address,bytes)"                 => handle_launch_mission,
    "stepMission(address)"                         => handle_step_mission,
    "commenceOnCommandEvent(address)"              => handle_commence_on_event,
    "setDroneConnection(address,uint64,uint64)"    => handle_set_drone_connection,
    "getMissionView(address)"                      => handle_get_mission_view,
}

fn handle_initialize(args: &CalldataReader) -> Result<i32, i32> {
    let label = args
        .dynamic_bytes(0)
        .unwrap_or(b"SwarmMesh Coordination Subnet v3.2");
    let len = label.len().min(64);
    let mut meta = [0u8; 65];
    meta[0] = len as u8;
    meta[1..1 + len].copy_from_slice(&label[..len]);
    storage::set(KEY_META, &meta[..1 + len]);
    ret::write_u64_word(1);
    Ok(32)
}

fn handle_launch_mission(args: &CalldataReader) -> Result<i32, i32> {
    let identity = args.address(0).ok_or(-3)?;
    let cfg = args.dynamic_bytes(1).ok_or(-3)?;

    let caller = context::msg_sender();
    if !is_authorized_for_identity(&caller, &identity) {
        return Err(-40);
    }

    let mission_id = bump_global_mission_id();
    let blk = context::block_number();
    let mut seed_in = [0u8; 60];
    seed_in[0..20].copy_from_slice(&identity);
    seed_in[20..40].copy_from_slice(&caller);
    seed_in[40..48].copy_from_slice(&blk.to_be_bytes());
    seed_in[48..52].copy_from_slice(&mission_id.to_be_bytes());
    if cfg.len() >= 20 {
        seed_in[52..59].copy_from_slice(&cfg[13..20]);
    }
    let entropy = keccak256_host(&seed_in);

    let mut m = SwarmMission::empty();
    configure_and_launch_mission(&mut m, cfg, &entropy, mission_id)?;
    save_mission(&identity, &m);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(mission_id as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&(m.drone_count as u64).to_be_bytes());
    ev[16..24].copy_from_slice(&(m.target_count as u64).to_be_bytes());
    events::emit(&[EV_SWARM_LAUNCHED, addr_topic(&identity)], &ev);

    ret::write_u64_word(mission_id as u64);
    Ok(32)
}

fn handle_step_mission(args: &CalldataReader) -> Result<i32, i32> {
    let identity = args.address(0).ok_or(-3)?;
    let caller = context::msg_sender();
    if !is_authorized_for_identity(&caller, &identity) {
        return Err(-40);
    }

    let mut m = load_mission(&identity);
    let mut prev_ready = [0u8; MAX_DRONES];
    let mut i = 0usize;
    while i < (m.drone_count as usize) {
        prev_ready[i] = m.drones[i].status;
        i += 1;
    }

    let step_res = step_mission_tick(&mut m)?;
    save_mission(&identity, &m);

    let id_topic = addr_topic(&identity);

    let mut t = 0usize;
    while t < (m.target_count as usize) {
        if (step_res.updated_targets & (1 << t)) != 0 {
            let mut ev = [0u8; 32];
            ev[0..8].copy_from_slice(&(m.mission_id as u64).to_be_bytes());
            ev[8..16].copy_from_slice(&(t as u64).to_be_bytes());
            ev[16..24].copy_from_slice(&(m.targets[t].searched_pct as u64).to_be_bytes());
            ev[24..32].copy_from_slice(&(m.targets[t].state as u64).to_be_bytes());
            events::emit(&[EV_SEARCH_PROGRESS, id_topic], &ev);
        }
        if (step_res.bda_assessed & (1 << t)) != 0 {
            let mut ev = [0u8; 40];
            ev[0..8].copy_from_slice(&(m.mission_id as u64).to_be_bytes());
            ev[8..16].copy_from_slice(&(t as u64).to_be_bytes());
            ev[16..24].copy_from_slice(&(m.targets[t].bda_assessor_drone as u64).to_be_bytes());
            ev[24..32].copy_from_slice(&(m.targets[t].bda_grade as u64).to_be_bytes());
            ev[32..40].copy_from_slice(&(m.targets[t].bda_damage_pct as u64).to_be_bytes());
            events::emit(&[EV_TARGET_BDA_ASSESSED, id_topic], &ev);
        }
        t += 1;
    }

    let mut h_idx = 0usize;
    while h_idx < (step_res.help_count as usize) {
        let hn = &step_res.help_notices[h_idx];
        let mut ev = [0u8; 40];
        ev[0..8].copy_from_slice(&(m.mission_id as u64).to_be_bytes());
        ev[8..16].copy_from_slice(&(hn.target_idx as u64).to_be_bytes());
        ev[16..24].copy_from_slice(&(hn.unit_count as u64).to_be_bytes());
        ev[24..32].copy_from_slice(&(hn.attack_drones as u64).to_be_bytes());
        ev[32..40].copy_from_slice(&(hn.deficit_needed as u64).to_be_bytes());
        events::emit(&[EV_SUBNET_HELP_REQUESTED, id_topic], &ev);
        h_idx += 1;
    }

    let mut r_idx = 0usize;
    while r_idx < (step_res.realloc_count as usize) {
        let rn = &step_res.realloc_notices[r_idx];
        let mut ev = [0u8; 40];
        ev[0..8].copy_from_slice(&(m.mission_id as u64).to_be_bytes());
        ev[8..16].copy_from_slice(&(rn.drone_idx as u64).to_be_bytes());
        ev[16..24].copy_from_slice(&(rn.from_target as u64).to_be_bytes());
        ev[24..32].copy_from_slice(&(rn.to_target as u64).to_be_bytes());
        ev[32..40].copy_from_slice(&(rn.ammo as u64).to_be_bytes());
        events::emit(&[EV_SUBNET_REALLOCATED, id_topic], &ev);
        r_idx += 1;
    }

    i = 0;
    while i < (m.drone_count as usize) {
        let st = m.drones[i].status;
        if (st == DRONE_READY_TARGET_LOCKED || st == DRONE_READY_AREA_EXHAUSTED)
            && prev_ready[i] != st
        {
            let mut ev = [0u8; 24];
            ev[0..8].copy_from_slice(&(m.mission_id as u64).to_be_bytes());
            ev[8..16].copy_from_slice(&(i as u64).to_be_bytes());
            ev[16..24].copy_from_slice(&(m.drones[i].assigned_target as u64).to_be_bytes());
            events::emit(&[EV_DRONE_READY, id_topic], &ev);
        }
        i += 1;
    }

    if step_res.command_issued {
        let (_, ready_live) = m.barrier_progress();
        let (acq_mask, miss_mask) = m.target_masks();
        let mut ev = [0u8; 32];
        ev[0..8].copy_from_slice(&(m.mission_id as u64).to_be_bytes());
        ev[8..16].copy_from_slice(&(ready_live as u64).to_be_bytes());
        ev[16..24].copy_from_slice(&(acq_mask as u64).to_be_bytes());
        ev[24..32].copy_from_slice(&(miss_mask as u64).to_be_bytes());
        events::emit(&[EV_SWARM_COMMAND_ISSUED, id_topic], &ev);
    }

    ret::write_u64_word(m.phase as u64);
    Ok(32)
}

fn handle_commence_on_event(args: &CalldataReader) -> Result<i32, i32> {
    let identity = args.address(0).ok_or(-3)?;
    let caller = context::msg_sender();
    if !is_authorized_for_identity(&caller, &identity) {
        return Err(-40);
    }

    let mut m = load_mission(&identity);
    let salt = (context::block_number() as u8) ^ identity[19];
    let engaged_cnt = execute_on_command_event(&mut m, salt)?;
    save_mission(&identity, &m);

    let (acq_mask, _) = m.target_masks();
    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(m.mission_id as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&(engaged_cnt as u64).to_be_bytes());
    ev[16..24].copy_from_slice(&(acq_mask as u64).to_be_bytes());
    events::emit(&[EV_SWARM_ACTION_EXECUTED, addr_topic(&identity)], &ev);

    ret::write_u64_word(engaged_cnt as u64);
    Ok(32)
}

fn handle_set_drone_connection(args: &CalldataReader) -> Result<i32, i32> {
    let identity = args.address(0).ok_or(-3)?;
    let d_idx = args.u64(1).ok_or(-3)? as usize;
    let conn_flag = if args.u64(2).unwrap_or(0) != 0 { 1u8 } else { 0u8 };

    let caller = context::msg_sender();
    if !is_authorized_for_identity(&caller, &identity) {
        return Err(-40);
    }

    let mut m = load_mission(&identity);
    if d_idx >= (m.drone_count as usize) {
        return Err(-25);
    }
    m.drones[d_idx].connected = conn_flag;
    if conn_flag == 0 {
        m.drones[d_idx].status = DRONE_DISCONNECTED;
        if m.phase == PHASE_INGRESS_AND_SEARCH {
            let (v_tot, v_live) = m.validator_counts();
            if v_tot >= 3 && (v_live as u16) * 3 <= (v_tot as u16) * 2 && v_live < 2 {
                m.phase = PHASE_QUORUM_LOST;
            } else {
                let (live_assigned, ready_assigned) = m.barrier_progress();
                if live_assigned > 0 && ready_assigned == live_assigned {
                    m.phase = PHASE_COMMAND_ISSUED;
                    m.command_issued_step = m.step_num as u16;
                    let (acq_mask, miss_mask) = m.target_masks();
                    let mut ev = [0u8; 32];
                    ev[0..8].copy_from_slice(&(m.mission_id as u64).to_be_bytes());
                    ev[8..16].copy_from_slice(&(ready_assigned as u64).to_be_bytes());
                    ev[16..24].copy_from_slice(&(acq_mask as u64).to_be_bytes());
                    ev[24..32].copy_from_slice(&(miss_mask as u64).to_be_bytes());
                    events::emit(&[EV_SWARM_COMMAND_ISSUED, addr_topic(&identity)], &ev);
                }
            }
        }
    } else if m.drones[d_idx].status == DRONE_DISCONNECTED {
        m.drones[d_idx].status = DRONE_TRANSIT_FORMATION;
    }

    save_mission(&identity, &m);
    ret::write_u64_word(m.phase as u64);
    Ok(32)
}

fn handle_get_mission_view(args: &CalldataReader) -> Result<i32, i32> {
    let identity = args.address(0).unwrap_or([0u8; 20]);
    let m = if identity == [0u8; 20] {
        SwarmMission::empty()
    } else {
        load_mission(&identity)
    };

    let (v_tot, v_live) = m.validator_counts();
    let (nv_tot, nv_live) = m.non_validator_counts();
    let (live_assigned, ready_assigned) = m.barrier_progress();
    let (acq_mask, miss_mask) = m.target_masks();
    let global_missions = read_global_mission_id();

    // 36B header + 16*23B drones (368B) + 8*25B targets (200B) = 604 bytes
    let mut out = [0u8; VIEW_BYTES];
    out[0] = m.phase;
    out[1] = m.step_num;
    out[2..4].copy_from_slice(&m.ao_x_min.to_be_bytes());
    out[4..6].copy_from_slice(&m.ao_y_min.to_be_bytes());
    out[6..8].copy_from_slice(&m.ao_x_max.to_be_bytes());
    out[8..10].copy_from_slice(&m.ao_y_max.to_be_bytes());
    out[10] = m.formation;
    out[11..13].copy_from_slice(&m.separation.to_be_bytes());
    out[13] = m.drone_count;
    out[14] = m.target_count;
    out[15] = v_tot;
    out[16] = v_live;
    out[17] = nv_tot;
    out[18] = nv_live;
    out[19] = live_assigned;
    out[20] = ready_assigned;
    out[21] = acq_mask;
    out[22] = miss_mask;
    out[23] = 0;
    out[24..28].copy_from_slice(&m.mission_id.to_be_bytes());
    out[28..30].copy_from_slice(&m.command_issued_step.to_be_bytes());
    out[30..32].copy_from_slice(&COORD_X_MAX.to_be_bytes());
    out[32..34].copy_from_slice(&COORD_Y_MAX.to_be_bytes());
    out[34..36].copy_from_slice(&(global_missions as u16).to_be_bytes());

    let mut pos = 36usize;
    let mut i = 0usize;
    while i < MAX_DRONES {
        let d = &m.drones[i];
        let t_idx = d.assigned_target as usize;
        let tgt_discovered = t_idx < (m.target_count as usize)
            && (m.targets[t_idx].state == TGT_IDENTIFIED_LOCKED
                || m.targets[t_idx].state == TGT_ENGAGED_AWAITING_BDA
                || m.targets[t_idx].state == TGT_BDA_ASSESSED);

        out[pos] = d.class_code;
        out[pos + 1] = d.is_validator;
        out[pos + 2] = d.capability;
        out[pos + 3] = d.status;
        out[pos + 4] = d.assigned_target;
        out[pos + 5] = d.recon_rank;
        out[pos + 6..pos + 8].copy_from_slice(&d.x.to_be_bytes());
        out[pos + 8..pos + 10].copy_from_slice(&d.y.to_be_bytes());
        out[pos + 10..pos + 12].copy_from_slice(&d.prev_x.to_be_bytes());
        out[pos + 12..pos + 14].copy_from_slice(&d.prev_y.to_be_bytes());
        out[pos + 14..pos + 16].copy_from_slice(&d.goal_x.to_be_bytes());
        out[pos + 16..pos + 18].copy_from_slice(&d.goal_y.to_be_bytes());
        out[pos + 18] = d.battery;
        out[pos + 19] = d.search_pct;
        out[pos + 20] = d.connected;
        out[pos + 21] = d.recon_team_size;
        out[pos + 22] = if tgt_discovered {
            d.assigned_subcell
        } else {
            0xFF
        };
        out[pos + 23] = d.ammo;
        out[pos + 24] = d.origin_target;
        pos += 25;
        i += 1;
    }

    let mut t = 0usize;
    while t < MAX_TARGETS {
        let tg = &m.targets[t];
        let discovered = tg.state == TGT_IDENTIFIED_LOCKED
            || tg.state == TGT_ENGAGED_AWAITING_BDA
            || tg.state == TGT_BDA_ASSESSED;

        out[pos] = tg.target_type;
        out[pos + 1] = tg.state;
        out[pos + 2..pos + 4].copy_from_slice(&tg.lk_x.to_be_bytes());
        out[pos + 4..pos + 6].copy_from_slice(&tg.lk_y.to_be_bytes());
        out[pos + 6..pos + 8].copy_from_slice(&tg.error_radius.to_be_bytes());
        out[pos + 8] = tg.recon_quota;
        out[pos + 9] = tg.engage_quota;
        out[pos + 10] = tg.searched_pct;
        out[pos + 11..pos + 13].copy_from_slice(&tg.sector_mask.to_be_bytes());
        // Strict Fog-of-War at ABI Boundary: hide exact position, rotation, and randomized 1..=6 unit count until sensor contact!
        if discovered {
            out[pos + 13..pos + 15].copy_from_slice(&tg.actual_x.to_be_bytes());
            out[pos + 15..pos + 17].copy_from_slice(&tg.actual_y.to_be_bytes());
        } else {
            out[pos + 13..pos + 15].copy_from_slice(&0xFFFFu16.to_be_bytes());
            out[pos + 15..pos + 17].copy_from_slice(&0xFFFFu16.to_be_bytes());
        }
        out[pos + 17] = tg.hits_applied;
        if tg.state == TGT_BDA_ASSESSED || tg.state == TGT_NOT_FOUND_EXHAUSTED {
            out[pos + 18] = tg.bda_grade;
            out[pos + 19] = tg.bda_damage_pct;
            out[pos + 20] = tg.bda_confidence_pct;
            out[pos + 21] = tg.bda_assessor_drone;
        } else {
            out[pos + 18] = BDA_PENDING;
            out[pos + 19] = 0;
            out[pos + 20] = 0;
            out[pos + 21] = 0xFF;
        }
        out[pos + 22] = if discovered { tg.rotation } else { 0xFF };
        out[pos + 23] = if discovered {
            tg.unit_count
        } else {
            tg.discovered_unit_mask.count_ones() as u8
        };
        out[pos + 24] = if discovered { tg.engaged_cell_mask } else { 0 };
        out[pos + 25] = if discovered { tg.help_requested } else { 0 };
        out[pos + 26] = tg.help_received;
        out[pos + 27] = tg.donated_count;
        out[pos + 28] = tg.discovered_unit_mask;

        // Progressive Fog-of-War Unit Coordinates (`6 * 4 = 24` bytes):
        // Reveal ONLY the dispersed units (`0..unit_count`) whose sectors have actually been swept!
        let mut u = 0usize;
        while u < 6 {
            let u_off = pos + 29 + u * 4;
            let is_unit_revealed = tg.actual_present == 1
                && (u as u8) < tg.unit_count
                && (discovered || (tg.discovered_unit_mask & (1u8 << u)) != 0);
            if is_unit_revealed {
                let (ux, uy) =
                    target_subcell_world_pos(tg, u, m.ao_x_min, m.ao_y_min, m.ao_x_max, m.ao_y_max);
                out[u_off..u_off + 2].copy_from_slice(&ux.to_be_bytes());
                out[u_off + 2..u_off + 4].copy_from_slice(&uy.to_be_bytes());
            } else {
                out[u_off..u_off + 2].copy_from_slice(&0xFFFFu16.to_be_bytes());
                out[u_off + 2..u_off + 4].copy_from_slice(&0xFFFFu16.to_be_bytes());
            }
            u += 1;
        }
        pos += 53;
        t += 1;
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

    fn build_cfg(
        drones: &[(u8, u8)],
        targets: &[(u8, u16, u16, u16, u8, u8, u8)],
        formation: u8,
        sep: u16,
    ) -> ([u8; 256], usize) {
        let mut buf = [0u8; 256];
        buf[0..2].copy_from_slice(&40u16.to_be_bytes());
        buf[2..4].copy_from_slice(&40u16.to_be_bytes());
        buf[4..6].copy_from_slice(&2360u16.to_be_bytes());
        buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        buf[8] = formation;
        buf[9..11].copy_from_slice(&sep.to_be_bytes());
        buf[11] = drones.len() as u8;
        buf[12] = targets.len() as u8;
        let mut p = 20usize;
        for &(cls, cap) in drones {
            buf[p] = cls;
            buf[p + 1] = cap;
            p += 2;
        }
        for &(tt, x, y, r, rq, eq, h) in targets {
            buf[p] = tt;
            buf[p + 1..p + 3].copy_from_slice(&x.to_be_bytes());
            buf[p + 3..p + 5].copy_from_slice(&y.to_be_bytes());
            buf[p + 5..p + 7].copy_from_slice(&r.to_be_bytes());
            buf[p + 7] = rq;
            buf[p + 8] = eq;
            buf[p + 9] = h;
            p += 10;
        }
        (buf, p)
    }

    #[test]
    fn fog_of_war_left_base_to_right_target_and_deconflicted_subcells() {
        // 1 Recon-Only + 4 Action units (1 Recon+Action + 3 Single-Use Pods) vs a 4-square SAM Radar on the right side!
        let drones = [
            (CLASS_VALIDATOR, CAP_RECON_ONLY),
            (CLASS_VALIDATOR, CAP_RECON_AND_ENGAGE),
            (CLASS_EXPENDABLE, 0),
            (CLASS_EXPENDABLE, 0),
            (CLASS_EXPENDABLE, 0),
        ];
        let targets = [(1, 1850, 720, 250, 2, 4, HINT_PRESENT_OUTER_DRIFT)];
        let (cfg, len) = build_cfg(&drones, &targets, FORM_V_WEDGE, 88);
        let entropy = [0x3Du8; 32];

        let mut m = SwarmMission::empty();
        configure_and_launch_mission(&mut m, &cfg[..len], &entropy, 1).unwrap();

        // Verify every drone starts at its exact Home Base bay on the LEFT side (`x < 300`)!
        for di in 0..5 {
            let (bx, by) = home_base_bay_coords(40, 40, 2360, 1400, di, 5);
            assert_eq!((m.drones[di].x, m.drones[di].y), (bx, by));
            assert!(m.drones[di].x < 300);
        }

        // At launch, target IS NOT at (1850, 720) and no drone has an assigned subcell yet!
        assert!(
            m.targets[0].actual_x != 1850 || m.targets[0].actual_y != 720,
            "Target must secretly drift away from Last Known center inside error radius!"
        );
        for di in 0..5 {
            assert_eq!(m.drones[di].assigned_subcell, 0xFF);
        }

        // Verify progressive multi-step search sweep & dispersed units!
        let mut search_steps_in_zone = 0usize;
        for _ in 0..40 {
            let sr = step_mission_tick(&mut m).unwrap();
            if m.targets[0].searched_pct > 0 && m.targets[0].searched_pct < 100 {
                search_steps_in_zone += 1;
            }
            if sr.command_issued {
                break;
            }
        }
        assert!(
            search_steps_in_zone >= 3,
            "Drones must spend multiple visible steps sweeping the search pattern, got {}",
            search_steps_in_zone
        );
        assert_eq!(m.phase, PHASE_COMMAND_ISSUED);
        assert_eq!(m.targets[0].state, TGT_IDENTIFIED_LOCKED);
        let u_cnt = m.targets[0].unit_count;
        assert!(
            (1..=6).contains(&u_cnt),
            "Target unit_count must be randomized between 1 and 6, got {}",
            u_cnt
        );
        assert_eq!(m.targets[0].discovered_unit_mask, (1u8 << u_cnt) - 1);

        let mut subcell_bits = 0u8;
        for di in 1..5 {
            let sc = m.drones[di].assigned_subcell;
            assert!(sc < u_cnt, "Expected valid subcell 0..{}, got {}", u_cnt - 1, sc);
            subcell_bits |= 1 << sc;
        }
        let expected_primary_cov = (4u8).min(u_cnt);
        assert_eq!(subcell_bits.count_ones() as u8, expected_primary_cov);

        execute_on_command_event(&mut m, 9).unwrap();
        let expected_after_followup = (5u8).min(u_cnt); // 1 Validator (2 ammo) + 3 Pods (1 ammo each) = 5 total ammo
        assert_eq!(m.targets[0].engaged_cell_mask.count_ones() as u8, expected_after_followup);
    }

    #[test]
    fn ultra_high_res_2400x1440_six_right_targets_split_search_and_bda_complete() {
        let drones = [
            (CLASS_VALIDATOR, CAP_RECON_ONLY),
            (CLASS_VALIDATOR, CAP_RECON_AND_ENGAGE),
            (CLASS_VALIDATOR, CAP_RECON_ONLY),
            (CLASS_VALIDATOR, CAP_RECON_AND_ENGAGE),
            (CLASS_VALIDATOR, CAP_RECON_AND_ENGAGE),
            (CLASS_VALIDATOR, CAP_RECON_ONLY),
            (CLASS_REPEATER, 0),
            (CLASS_EXPENDABLE, 0),
            (CLASS_EXPENDABLE, 0),
            (CLASS_EXPENDABLE, 0),
            (CLASS_EXPENDABLE, 0),
            (CLASS_EXPENDABLE, 0),
        ];
        let targets = [
            (1, 1340, 320, 155, 1, 2, HINT_PRESENT_UNKNOWN_POS),
            (2, 1780, 310, 245, 1, 1, HINT_PRESENT_OUTER_DRIFT),
            (3, 2120, 480, 235, 1, 1, HINT_PRESENT_UNKNOWN_POS),
            (6, 2080, 1080, 165, 1, 1, HINT_PRESENT_INNER_DRIFT),
            (7, 1360, 1060, 150, 1, 2, HINT_PRESENT_UNKNOWN_POS),
            (4, 1740, 820, 230, 1, 1, HINT_VACATED_ABSENT),
        ];
        let (cfg, len) = build_cfg(&drones, &targets, FORM_DIAMOND, 88);
        let entropy = [0x5Au8; 32];

        let mut m = SwarmMission::empty();
        configure_and_launch_mission(&mut m, &cfg[..len], &entropy, 2).unwrap();

        for _ in 0..64 {
            let sr = step_mission_tick(&mut m).unwrap();
            if sr.command_issued {
                break;
            }
        }
        assert_eq!(m.phase, PHASE_COMMAND_ISSUED);

        let engaged = execute_on_command_event(&mut m, 7).unwrap();
        assert_eq!(engaged, 5);
        assert_eq!(m.phase, PHASE_BDA_SWEEP);

        for _ in 0..16 {
            if m.phase == PHASE_MISSION_COMPLETE {
                break;
            }
            step_mission_tick(&mut m).unwrap();
        }
        assert_eq!(m.phase, PHASE_MISSION_COMPLETE);
        for ti in 0..5 {
            assert_eq!(m.targets[ti].state, TGT_BDA_ASSESSED);
        }
        assert_eq!(m.targets[5].state, TGT_NOT_FOUND_EXHAUSTED);
    }

    #[test]
    fn explicit_per_drone_subnet_override_routes_drones_to_chosen_targets() {
        // Upper nibble `(subnet << 4)` pins D0 to Subnet 3 (T3, idx 2) and D1 to Subnet 2 (T2, idx 1)!
        let drones = [
            (CLASS_VALIDATOR, (3 << 4) | CAP_RECON_AND_ENGAGE),
            (CLASS_EXPENDABLE, 2 << 4),
            (CLASS_VALIDATOR, CAP_RECON_AND_ENGAGE), // Auto -> fills remaining T1 (idx 0)
            (CLASS_REPEATER, 3 << 4),                // Repeater pinned to Subnet 3 (T3, idx 2)
        ];
        let targets = [
            (1, 1340, 320, 140, 1, 1, HINT_PRESENT_UNKNOWN_POS),
            (2, 1780, 520, 140, 1, 1, HINT_PRESENT_UNKNOWN_POS),
            (5, 2080, 960, 140, 1, 1, HINT_PRESENT_UNKNOWN_POS),
        ];
        let (cfg, len) = build_cfg(&drones, &targets, FORM_V_WEDGE, 88);
        let entropy = [0x33u8; 32];
        let mut m = SwarmMission::empty();
        configure_and_launch_mission(&mut m, &cfg[..len], &entropy, 9).unwrap();

        assert_eq!(m.drones[0].assigned_target, 2);
        assert_eq!(m.drones[1].assigned_target, 1);
        assert_eq!(m.drones[2].assigned_target, 0);
        assert_eq!(m.drones[3].assigned_target, 2);
    }

    #[test]
    fn cross_subnet_help_request_and_automatic_surplus_reallocation() {
        // Subnet 1 (T1) starts with 2 Recon+Attack drones; Subnet 2 (T2) starts with 5 Recon+Attack drones!
        let drones = [
            (CLASS_VALIDATOR, (1 << 4) | CAP_RECON_AND_ENGAGE),
            (CLASS_VALIDATOR, (1 << 4) | CAP_RECON_AND_ENGAGE),
            (CLASS_VALIDATOR, (2 << 4) | CAP_RECON_AND_ENGAGE),
            (CLASS_VALIDATOR, (2 << 4) | CAP_RECON_AND_ENGAGE),
            (CLASS_VALIDATOR, (2 << 4) | CAP_RECON_AND_ENGAGE),
            (CLASS_VALIDATOR, (2 << 4) | CAP_RECON_AND_ENGAGE),
            (CLASS_VALIDATOR, (2 << 4) | CAP_RECON_AND_ENGAGE),
        ];
        let targets = [
            (1, 1540, 380, 180, 2, 2, HINT_PRESENT_UNKNOWN_POS),
            (3, 1620, 980, 180, 5, 5, HINT_PRESENT_UNKNOWN_POS),
        ];
        let (cfg, len) = build_cfg(&drones, &targets, FORM_DIAMOND, 88);
        let entropy = [0x77u8; 32];
        let mut m = SwarmMission::empty();
        configure_and_launch_mission(&mut m, &cfg[..len], &entropy, 42).unwrap();

        // Force T1 = 5 enemy units (deficit of +3 vs 2 drones!) and T2 = 2 enemy units (surplus of +3 vs 5 drones!)
        m.targets[0].unit_count = 5;
        m.targets[1].unit_count = 2;

        let mut total_help_events = 0u8;
        let mut total_realloc_events = 0u8;
        for _ in 0..48 {
            let sr = step_mission_tick(&mut m).unwrap();
            total_help_events += sr.help_count;
            total_realloc_events += sr.realloc_count;
            if sr.command_issued {
                break;
            }
        }

        assert_eq!(m.phase, PHASE_COMMAND_ISSUED);
        assert_eq!(total_help_events, 1);
        assert_eq!(m.targets[0].help_requested, 3);
        assert_eq!(m.targets[0].help_received, 3);
        assert_eq!(m.targets[1].donated_count, 3);
        assert_eq!(total_realloc_events, 3);

        // Execute strike and verify all 5 units of T1 AND both 2 units of T2 are struck!
        execute_on_command_event(&mut m, 5).unwrap();
        assert_eq!(m.targets[0].engaged_cell_mask, 0b1_1111);
        assert_eq!(m.targets[1].engaged_cell_mask, 0b11);
        assert!(m.targets[0].pending_damage_pct >= 94);
        assert!(m.targets[1].pending_damage_pct >= 94);
    }
}
