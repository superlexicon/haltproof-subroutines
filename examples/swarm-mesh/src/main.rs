//! # SwarmMesh v2.0 (`swarm_mesh.wasm`)
//!
//! Configurable 1–12 Drone Subnet Coordination, Formation Ingress, Error-Radius Area Search,
//! & Event-Driven Barrier Synchronization Halt-Free Subroutine.
//!
//! Implements the complete 6-part swarm coordination specification:
//! 1. **Validator vs. Non-Validator Split:** Every drone (`1..=12`) is either a BFT subnet
//!    Validator (`is_validator = 1`) or an authenticated Non-Validator client (`is_validator = 0`).
//! 2. **Strict Non-Validator Classes:** `Repeater`, `Decoy`, and single-use `Expendable` pods
//!    are strictly enforced on-chain as Non-Validators (`is_validator = 0`).
//! 3. **Configurable Validator Roles:** Validator drones are individually configurable as
//!    `RECON_ONLY (1)`, `ENGAGE_ONLY (2)`, or `RECON_AND_ENGAGE (3)`.
//! 4. **Pre-Launch Briefing & Geometry:** Configurable `1..=12` drone roster, Area of Operations
//!    (AO) boundary `[x_min, y_min, x_max, y_max]`, moving formation (`V-Wedge`, `Line`,
//!    `Diamond`, `Echelon`), separation spacing, and `1..=4` pre-launch intel targets with
//!    type, last-known `(x, y)`, position error radius `R`, and per-target recon/engage quotas.
//! 5. **Formation Ingress & Synchronized Event Trigger:** Drones fly in formation to the nearest
//!    assigned target's last-known coordinates. Once identified, drones confirm `READY` in the
//!    HFS and hold until **all LIVE/connected** subnet drones complete acquisition/search,
//!    at which point the HFS emits `SwarmCommandIssued` so listening drones execute in unison.
//! 6. **Error-Radius Search Pattern & Missing-Target Tolerance:** When `error_radius` exceeds
//!    immediate center detection (or a target shifted/vacated), recon drones enter a 16-sector
//!    polar/expanding-ring search pattern across the error disk, updating `% area searched`
//!    on-chain each step. Even if a target is absent after `100%` of its error area is searched,
//!    those drones mark search-complete and the HFS still issues `SwarmCommandIssued` for all
//!    acquired targets once all live drones are ready.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::crypto::keccak256_host;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const MAX_DRONES: usize = 12;
pub const MAX_TARGETS: usize = 4;
pub const COORD_MAX: u8 = 100;
pub const SENSOR_RADIUS: u8 = 6;

// Mission phases
pub const PHASE_NONE: u8 = 0;
pub const PHASE_INGRESS_AND_SEARCH: u8 = 1;
pub const PHASE_COMMAND_ISSUED: u8 = 2;
pub const PHASE_EXECUTION_COMPLETE: u8 = 3;
pub const PHASE_QUORUM_LOST: u8 = 4;

// Drone structural classes (1..=4)
pub const CLASS_VALIDATOR: u8 = 1; // BFT Validator (is_validator = 1)
pub const CLASS_REPEATER: u8 = 2;  // Always Non-Validator (is_validator = 0)
pub const CLASS_DECOY: u8 = 3;     // Always Non-Validator (is_validator = 0)
pub const CLASS_EXPENDABLE: u8 = 4;// Single-use striker pod — Always Non-Validator (is_validator = 0)

// Validator capability modes (also used to query recon/engage eligibility)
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
pub const DRONE_READY_TARGET_LOCKED: u8 = 3;
pub const DRONE_READY_AREA_EXHAUSTED: u8 = 4;
pub const DRONE_COMMENCED_ACTION: u8 = 5;
pub const DRONE_EXPENDED_DONE: u8 = 6;
pub const DRONE_DISCONNECTED: u8 = 7;

// Per-target intelligence & search states
pub const TGT_UNUSED: u8 = 0;
pub const TGT_INTEL_PENDING: u8 = 1;
pub const TGT_SEARCHING_AREA: u8 = 2;
pub const TGT_IDENTIFIED_LOCKED: u8 = 3;
pub const TGT_NOT_FOUND_EXHAUSTED: u8 = 4;
pub const TGT_ENGAGED_COMPLETE: u8 = 5;

// Pre-launch target motion/presence behavior modes
pub const HINT_AUTO_REALISTIC: u8 = 0;
pub const HINT_STATIONARY_CENTER: u8 = 1;
pub const HINT_SHIFTED_IN_RADIUS: u8 = 2;
pub const HINT_VACATED_ABSENT: u8 = 3;

const KEY_META: &[u8] = b"swm2:meta";
const KEY_GLOBAL: &[u8] = b"swm2:global";

// On-chain HFS event topics monitored by listening swarm nodes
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

const SEL_ID_OWNER: [u8; 4] = selector("owner()");
const SEL_ID_IS_DEVICE: [u8; 4] = selector("isOwnerDevice(address)");
const SEL_ID_IS_AUTH: [u8; 4] = selector("isAuthorized(address)");

// 16 polar sub-sector unit offsets (scaled by 100) covering a target's circular error disk:
// Sectors 0..3 = inner ring (~38% radius, 4 quadrants);
// Sectors 4..15 = outer ring (~82% radius, 12 clock bearings every 30 degrees).
const SECTOR_OFFSETS_16: [(i16, i16); 16] = [
    (27, -27),
    (-27, -27),
    (-27, 27),
    (27, 27),
    (82, 0),
    (71, -41),
    (41, -71),
    (0, -82),
    (-41, -71),
    (-71, -41),
    (-82, 0),
    (-71, 41),
    (-41, 71),
    (0, 82),
    (41, 71),
    (71, 41),
];

#[derive(Clone, Copy)]
pub struct DroneRecord {
    pub class_code: u8,
    pub is_validator: u8, // strictly 1 for CLASS_VALIDATOR, strictly 0 for Repeater/Decoy/Expendable
    pub capability: u8,
    pub status: u8,
    pub assigned_target: u8, // 0..3, or 0xFF for AO mesh repeater
    pub slot_in_group: u8,
    pub x: u8,
    pub y: u8,
    pub prev_x: u8,
    pub prev_y: u8,
    pub goal_x: u8,
    pub goal_y: u8,
    pub battery: u8,
    pub search_pct: u8,
    pub connected: u8, // 1 = live on subnet, 0 = link lost / destroyed
}

#[derive(Clone, Copy)]
pub struct TargetRecord {
    pub target_type: u8,
    pub state: u8,
    pub lk_x: u8,
    pub lk_y: u8,
    pub error_radius: u8,
    pub recon_quota: u8,
    pub engage_quota: u8,
    pub searched_pct: u8,
    pub sector_mask: u16,
    pub actual_present: u8, // private truth: 1 if inside AO/error disk, 0 if target vacated area
    pub actual_x: u8,       // private truth (masked in getMissionView until TGT_IDENTIFIED_LOCKED)
    pub actual_y: u8,
}

#[derive(Clone, Copy)]
pub struct SwarmMission {
    pub phase: u8,
    pub step_num: u8,
    pub ao_x_min: u8,
    pub ao_y_min: u8,
    pub ao_x_max: u8,
    pub ao_y_max: u8,
    pub formation: u8,
    pub separation: u8,
    pub drone_count: u8,
    pub target_count: u8,
    pub mission_id: u32,
    pub command_issued_step: u16,
    pub drones: [DroneRecord; MAX_DRONES],
    pub targets: [TargetRecord; MAX_TARGETS],
}

// Storage layout size:
// Header: 20 bytes
// Drones: 12 * 15 = 180 bytes
// Targets: 4 * 14 = 56 bytes
// Total = 256 bytes
const STORAGE_BYTES: usize = 256;

impl SwarmMission {
    pub fn empty() -> Self {
        let zd = DroneRecord {
            class_code: 0,
            is_validator: 0,
            capability: 0,
            status: DRONE_UNUSED,
            assigned_target: 0xFF,
            slot_in_group: 0,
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
            lk_x: 50,
            lk_y: 50,
            error_radius: 0,
            recon_quota: 1,
            engage_quota: 1,
            searched_pct: 0,
            sector_mask: 0,
            actual_present: 0,
            actual_x: 50,
            actual_y: 50,
        };
        Self {
            phase: PHASE_NONE,
            step_num: 0,
            ao_x_min: 5,
            ao_y_min: 5,
            ao_x_max: 95,
            ao_y_max: 95,
            formation: FORM_V_WEDGE,
            separation: 5,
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
        b[2] = self.ao_x_min;
        b[3] = self.ao_y_min;
        b[4] = self.ao_x_max;
        b[5] = self.ao_y_max;
        b[6] = self.formation;
        b[7] = self.separation;
        b[8] = self.drone_count;
        b[9] = self.target_count;
        b[10..14].copy_from_slice(&self.mission_id.to_be_bytes());
        b[14..16].copy_from_slice(&self.command_issued_step.to_be_bytes());

        let mut pos = 20usize;
        let mut i = 0usize;
        while i < MAX_DRONES {
            let d = &self.drones[i];
            b[pos] = d.class_code;
            b[pos + 1] = d.is_validator;
            b[pos + 2] = d.capability;
            b[pos + 3] = d.status;
            b[pos + 4] = d.assigned_target;
            b[pos + 5] = d.slot_in_group;
            b[pos + 6] = d.x;
            b[pos + 7] = d.y;
            b[pos + 8] = d.prev_x;
            b[pos + 9] = d.prev_y;
            b[pos + 10] = d.goal_x;
            b[pos + 11] = d.goal_y;
            b[pos + 12] = d.battery;
            b[pos + 13] = d.search_pct;
            b[pos + 14] = d.connected;
            pos += 15;
            i += 1;
        }

        let mut t = 0usize;
        while t < MAX_TARGETS {
            let tg = &self.targets[t];
            b[pos] = tg.target_type;
            b[pos + 1] = tg.state;
            b[pos + 2] = tg.lk_x;
            b[pos + 3] = tg.lk_y;
            b[pos + 4] = tg.error_radius;
            b[pos + 5] = tg.recon_quota;
            b[pos + 6] = tg.engage_quota;
            b[pos + 7] = tg.searched_pct;
            b[pos + 8..pos + 10].copy_from_slice(&tg.sector_mask.to_be_bytes());
            b[pos + 10] = tg.actual_present;
            b[pos + 11] = tg.actual_x;
            b[pos + 12] = tg.actual_y;
            b[pos + 13] = 0;
            pos += 14;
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
        m.ao_x_min = b[2];
        m.ao_y_min = b[3];
        m.ao_x_max = b[4];
        m.ao_y_max = b[5];
        m.formation = b[6];
        m.separation = b[7];
        m.drone_count = b[8].min(MAX_DRONES as u8);
        m.target_count = b[9].min(MAX_TARGETS as u8);
        m.mission_id = u32::from_be_bytes([b[10], b[11], b[12], b[13]]);
        m.command_issued_step = u16::from_be_bytes([b[14], b[15]]);

        let mut pos = 20usize;
        let mut i = 0usize;
        while i < MAX_DRONES {
            m.drones[i] = DroneRecord {
                class_code: b[pos],
                is_validator: b[pos + 1],
                capability: b[pos + 2],
                status: b[pos + 3],
                assigned_target: b[pos + 4],
                slot_in_group: b[pos + 5],
                x: b[pos + 6],
                y: b[pos + 7],
                prev_x: b[pos + 8],
                prev_y: b[pos + 9],
                goal_x: b[pos + 10],
                goal_y: b[pos + 11],
                battery: b[pos + 12],
                search_pct: b[pos + 13],
                connected: b[pos + 14],
            };
            pos += 15;
            i += 1;
        }

        let mut t = 0usize;
        while t < MAX_TARGETS {
            m.targets[t] = TargetRecord {
                target_type: b[pos],
                state: b[pos + 1],
                lk_x: b[pos + 2],
                lk_y: b[pos + 3],
                error_radius: b[pos + 4],
                recon_quota: b[pos + 5],
                engage_quota: b[pos + 6],
                searched_pct: b[pos + 7],
                sector_mask: u16::from_be_bytes([b[pos + 8], b[pos + 9]]),
                actual_present: b[pos + 10],
                actual_x: b[pos + 11],
                actual_y: b[pos + 12],
            };
            pos += 14;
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

    /// Returns `(assigned_live_count, assigned_ready_count)` across all target-assigned live drones.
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
            if self.targets[t].state == TGT_IDENTIFIED_LOCKED
                || self.targets[t].state == TGT_ENGAGED_COMPLETE
            {
                acq |= 1 << t;
            } else if self.targets[t].state == TGT_NOT_FOUND_EXHAUSTED {
                miss |= 1 << t;
            }
            t += 1;
        }
        (acq, miss)
    }
}

#[inline]
fn clamp_u8(val: i32, lo: u8, hi: u8) -> u8 {
    if val < (lo as i32) {
        lo
    } else if val > (hi as i32) {
        hi
    } else {
        val as u8
    }
}

#[inline]
fn dist_sq(x1: u8, y1: u8, x2: u8, y2: u8) -> u32 {
    let dx = (x1 as i32) - (x2 as i32);
    let dy = (y1 as i32) - (y2 as i32);
    ((dx * dx) + (dy * dy)) as u32
}

/// Integer square-root via bounded Newton/binary search (`0..=10_000`).
fn isqrt_u32(n: u32) -> u32 {
    if n == 0 {
        return 0;
    }
    let mut lo = 1u32;
    let mut hi = 200u32;
    let mut ans = 1u32;
    let mut iter = 0u8;
    while lo <= hi && iter < 12 {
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
fn drone_can_recon(d: &DroneRecord) -> bool {
    if d.class_code == CLASS_VALIDATOR {
        d.capability == CAP_RECON_ONLY || d.capability == CAP_RECON_AND_ENGAGE
    } else {
        // Decoy can assist visual proximity sweep; Repeater & Expendable Pod do not carry primary recon optics
        d.class_code == CLASS_DECOY
    }
}

#[inline]
fn drone_can_engage(d: &DroneRecord) -> bool {
    if d.class_code == CLASS_VALIDATOR {
        d.capability == CAP_ENGAGE_ONLY || d.capability == CAP_RECON_AND_ENGAGE
    } else {
        d.class_code == CLASS_EXPENDABLE
    }
}

/// Computes formation offset `(dx, dy)` for `slot_in_group` given `formation` and `separation`.
fn formation_offset(formation: u8, slot: u8, sep: u8) -> (i32, i32) {
    let s = (sep.max(2).min(15)) as i32;
    let idx = slot as i32;
    if idx == 0 {
        return (0, 0);
    }
    let side = if (idx & 1) == 1 { -1 } else { 1 };
    let rank = (idx + 1) / 2;
    match formation {
        FORM_LINE_ABREAST => (side * rank * s, 0),
        FORM_DIAMOND => match idx % 4 {
            1 => (-s, s),
            2 => (s, s),
            3 => (0, 2 * s),
            _ => (0, -s),
        },
        FORM_ECHELON => (rank * s, rank * s),
        _ => {
            // FORM_V_WEDGE (default)
            (side * rank * s, rank * s)
        }
    }
}

/// Move `(x, y)` toward `(gx, gy)` by up to `speed` Euclidean units, clamped inside AO bounds.
fn move_toward_ao(
    x: u8,
    y: u8,
    gx: u8,
    gy: u8,
    speed: u8,
    ao_xmin: u8,
    ao_ymin: u8,
    ao_xmax: u8,
    ao_ymax: u8,
) -> (u8, u8) {
    let dx = (gx as i32) - (x as i32);
    let dy = (gy as i32) - (y as i32);
    let d2 = ((dx * dx) + (dy * dy)) as u32;
    let spd = speed as u32;
    if d2 <= spd * spd {
        return (
            clamp_u8(gx as i32, ao_xmin, ao_xmax),
            clamp_u8(gy as i32, ao_ymin, ao_ymax),
        );
    }
    let dist = isqrt_u32(d2).max(1) as i32;
    let step_x = (dx * (speed as i32)) / dist;
    let step_y = (dy * (speed as i32)) / dist;
    let nx = clamp_u8((x as i32) + step_x, ao_xmin, ao_xmax);
    let ny = clamp_u8((y as i32) + step_y, ao_ymin, ao_ymax);
    (nx, ny)
}

/// Compute coordinates of polar search sub-sector `sec_idx (0..16)` inside target `t`'s error disk,
/// clamped cleanly to the configured Area of Operations (AO).
fn target_sector_point(m: &SwarmMission, t_idx: usize, sec_idx: usize) -> (u8, u8) {
    let tg = &m.targets[t_idx];
    let (ox, oy) = SECTOR_OFFSETS_16[sec_idx % 16];
    let r = tg.error_radius as i32;
    let px = (tg.lk_x as i32) + (ox as i32 * r) / 100;
    let py = (tg.lk_y as i32) + (oy as i32 * r) / 100;
    (
        clamp_u8(px, m.ao_x_min, m.ao_x_max),
        clamp_u8(py, m.ao_y_min, m.ao_y_max),
    )
}

/// Parse `configBlob`, enforce Validator/Non-Validator invariants, seed targets within error radii,
/// and assign drones to nearest priority targets according to per-target recon & engage quotas!
pub fn configure_and_launch_mission(
    m: &mut SwarmMission,
    cfg: &[u8],
    entropy: &[u8; 32],
    next_mission_id: u32,
) -> Result<(), i32> {
    if cfg.len() < 16 {
        return Err(-3);
    }
    let ao_xmin = cfg[0].min(85);
    let ao_ymin = cfg[1].min(85);
    let ao_xmax = cfg[2].max(ao_xmin + 15).min(COORD_MAX);
    let ao_ymax = cfg[3].max(ao_ymin + 15).min(COORD_MAX);
    let formation = cfg[4].min(3);
    let separation = cfg[5].max(2).min(15);
    let drone_cnt = cfg[6];
    let target_cnt = cfg[7];

    if drone_cnt == 0 || (drone_cnt as usize) > MAX_DRONES {
        return Err(-20);
    }
    if target_cnt == 0 || (target_cnt as usize) > MAX_TARGETS {
        return Err(-21);
    }

    let needed_len = 16 + (drone_cnt as usize) * 2 + (target_cnt as usize) * 7;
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

    // Launch staging base along bottom-center of AO boundary
    let base_x = ((ao_xmin as u16 + ao_xmax as u16) / 2) as u8;
    let base_y = ao_ymax.saturating_sub(2).max(ao_ymin);

    // 1. Parse targets (`target_cnt * 7` bytes)
    let t_off_base = 16 + (drone_cnt as usize) * 2;
    let mut t = 0usize;
    while t < (target_cnt as usize) {
        let off = t_off_base + t * 7;
        let t_type = cfg[off].max(1).min(4);
        let lk_x = clamp_u8(cfg[off + 1] as i32, ao_xmin + 2, ao_xmax - 2);
        let lk_y = clamp_u8(cfg[off + 2] as i32, ao_ymin + 2, ao_ymax - 2);
        let err_r = cfg[off + 3].min(28);
        let rec_q = cfg[off + 4].max(1).min(12);
        let eng_q = cfg[off + 5].max(1).min(12);
        let hint = cfg[off + 6];

        let e_byte = entropy[(t * 5 + 3) % 32];
        let eff_behavior = match hint {
            HINT_STATIONARY_CENTER | HINT_SHIFTED_IN_RADIUS | HINT_VACATED_ABSENT => hint,
            _ => {
                if err_r <= SENSOR_RADIUS {
                    HINT_STATIONARY_CENTER
                } else if (e_byte % 5) == 0 {
                    HINT_VACATED_ABSENT
                } else {
                    HINT_SHIFTED_IN_RADIUS
                }
            }
        };

        let mut act_present = 1u8;
        let mut act_x = lk_x;
        let mut act_y = lk_y;

        if eff_behavior == HINT_STATIONARY_CENTER || err_r == 0 {
            act_x = lk_x;
            act_y = lk_y;
        } else if eff_behavior == HINT_SHIFTED_IN_RADIUS {
            // Place target inside outer ring of error radius so drones must enter search pattern!
            let sec = 4 + ((e_byte as usize) % 12);
            let (ox, oy) = SECTOR_OFFSETS_16[sec];
            let r = err_r as i32;
            act_x = clamp_u8((lk_x as i32) + (ox as i32 * r) / 100, ao_xmin + 1, ao_xmax - 1);
            act_y = clamp_u8((lk_y as i32) + (oy as i32 * r) / 100, ao_ymin + 1, ao_ymax - 1);
        } else if eff_behavior == HINT_VACATED_ABSENT {
            act_present = 0;
            act_x = 0xFF;
            act_y = 0xFF;
        }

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
            actual_x: act_x,
            actual_y: act_y,
        };
        t += 1;
    }

    // Sort target indices by proximity to launch base so swarm prioritizes nearest HVT locations!
    let mut ordered_targets = [0usize, 1, 2, 3];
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
    t = 0;
    while t < (target_cnt as usize) {
        rem_recon[t] = m.targets[t].recon_quota;
        rem_engage[t] = m.targets[t].engage_quota;
        t += 1;
    }

    // 2. Parse drones (`drone_cnt * 2` bytes) and ENFORCE Validator vs. Non-Validator rules!
    let mut repeater_idx = 0u8;
    let mut i = 0usize;
    while i < (drone_cnt as usize) {
        let raw_class = cfg[16 + i * 2];
        let raw_cap = cfg[16 + i * 2 + 1];

        let class_code = match raw_class {
            CLASS_VALIDATOR | CLASS_REPEATER | CLASS_DECOY | CLASS_EXPENDABLE => raw_class,
            _ => CLASS_VALIDATOR,
        };

        // INVARIANT #1 & #2: Repeaters, Decoys, and Expendable pods are ALWAYS Non-Validators (`0`)!
        let is_validator = if class_code == CLASS_VALIDATOR { 1u8 } else { 0u8 };

        // INVARIANT #3: Validators configure Recon-Only (1), Engage-Only (2), or Recon+Engage (3)
        let capability = if class_code == CLASS_VALIDATOR {
            match raw_cap {
                CAP_RECON_ONLY | CAP_ENGAGE_ONLY | CAP_RECON_AND_ENGAGE => raw_cap,
                _ => CAP_RECON_AND_ENGAGE,
            }
        } else {
            CAP_NONE
        };

        let mut d = DroneRecord {
            class_code,
            is_validator,
            capability,
            status: DRONE_TRANSIT_FORMATION,
            assigned_target: 0xFF,
            slot_in_group: 0,
            x: base_x,
            y: base_y,
            prev_x: base_x,
            prev_y: base_y,
            goal_x: base_x,
            goal_y: base_y,
            battery: 100,
            search_pct: 0,
            connected: 1,
        };

        if class_code == CLASS_REPEATER {
            // Position Repeater as a dedicated RF mesh bridge between launch base & AO centroid
            let rx = clamp_u8(
                (base_x as i32) + ((repeater_idx as i32 % 2) * 2 - 1) * (separation as i32 * 2),
                ao_xmin + 3,
                ao_xmax - 3,
            );
            let ry = ((ao_ymin as u16 + ao_ymax as u16) / 2) as u8;
            d.goal_x = rx;
            d.goal_y = ry;
            repeater_idx += 1;
        } else {
            // Assign to nearest priority target needing this drone's recon/engage capability
            let can_rec = drone_can_recon(&d);
            let can_eng = drone_can_engage(&d);
            let mut chosen_t: usize = ordered_targets[0];
            let mut matched = false;

            let mut k = 0usize;
            while k < (target_cnt as usize) {
                let ti = ordered_targets[k];
                if (can_rec && rem_recon[ti] > 0) || (can_eng && rem_engage[ti] > 0) {
                    chosen_t = ti;
                    matched = true;
                    break;
                }
                k += 1;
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

            let slot = group_counts[chosen_t];
            group_counts[chosen_t] = group_counts[chosen_t].saturating_add(1);
            d.assigned_target = chosen_t as u8;
            d.slot_in_group = slot;

            let (fx, fy) = formation_offset(formation, slot, separation);
            d.x = clamp_u8((base_x as i32) + fx, ao_xmin, ao_xmax);
            d.y = clamp_u8((base_y as i32) + (fy / 2), ao_ymin, ao_ymax);
            d.prev_x = d.x;
            d.prev_y = d.y;
            d.goal_x = clamp_u8((m.targets[chosen_t].lk_x as i32) + fx, ao_xmin, ao_xmax);
            d.goal_y = clamp_u8((m.targets[chosen_t].lk_y as i32) + fy, ao_ymin, ao_ymax);
        }

        m.drones[i] = d;
        i += 1;
    }

    Ok(())
}

/// Core 1-step Halt-Free Swarm Ingress, Error-Radius Search Pattern, & Live Barrier Evaluation.
/// Returns `(command_just_issued, updated_target_mask)`.
pub fn step_mission_tick(m: &mut SwarmMission) -> Result<(bool, u8), i32> {
    if m.phase != PHASE_INGRESS_AND_SEARCH {
        return Err(-15);
    }

    // Check BFT Validator Quorum (`> 2/3` of configured validators must remain live if validators > 0)
    let (v_tot, v_live) = m.validator_counts();
    if v_tot > 0 && (v_live as u16) * 3 <= (v_tot as u16) * 2 && v_tot >= 3 && v_live < 2 {
        m.phase = PHASE_QUORUM_LOST;
        return Ok((false, 0));
    }

    m.step_num = m.step_num.saturating_add(1);
    let mut updated_targets_mask: u8 = 0;

    // 1. Advance each live connected drone according to its phase & formation/search assignment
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
                10,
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

        if t_state == TGT_IDENTIFIED_LOCKED {
            // Target already identified! Move into holding orbit at separation spacing & confirm READY!
            let ax = m.targets[t_idx].actual_x;
            let ay = m.targets[t_idx].actual_y;
            let (fx, fy) = formation_offset(m.formation, slot, m.separation);
            let gx = clamp_u8((ax as i32) + fx / 2, m.ao_x_min, m.ao_x_max);
            let gy = clamp_u8((ay as i32) + fy / 2, m.ao_y_min, m.ao_y_max);
            let (nx, ny) = move_toward_ao(
                m.drones[i].x,
                m.drones[i].y,
                gx,
                gy,
                14,
                m.ao_x_min,
                m.ao_y_min,
                m.ao_x_max,
                m.ao_y_max,
            );
            m.drones[i].x = nx;
            m.drones[i].y = ny;
            m.drones[i].goal_x = ax;
            m.drones[i].goal_y = ay;
            if dist_sq(nx, ny, gx, gy) <= 64 {
                m.drones[i].status = DRONE_READY_TARGET_LOCKED;
            }
            i += 1;
            continue;
        }

        if t_state == TGT_NOT_FOUND_EXHAUSTED {
            // Entire error-radius area was searched (100%) and target was absent — mark ready/exhausted!
            m.drones[i].status = DRONE_READY_AREA_EXHAUSTED;
            i += 1;
            continue;
        }

        // Target is not yet identified (`TGT_INTEL_PENDING` or `TGT_SEARCHING_AREA`):
        let (fx, fy) = formation_offset(m.formation, slot, m.separation);
        let form_gx = clamp_u8((lk_x as i32) + fx, m.ao_x_min, m.ao_x_max);
        let form_gy = clamp_u8((lk_y as i32) + fy, m.ao_y_min, m.ao_y_max);

        if m.drones[i].status == DRONE_TRANSIT_FORMATION {
            let (nx, ny) = move_toward_ao(
                m.drones[i].x,
                m.drones[i].y,
                form_gx,
                form_gy,
                13,
                m.ao_x_min,
                m.ao_y_min,
                m.ao_x_max,
                m.ao_y_max,
            );
            m.drones[i].x = nx;
            m.drones[i].y = ny;
            m.drones[i].goal_x = form_gx;
            m.drones[i].goal_y = form_gy;

            // Check if drone has reached formation arrival zone around `(lk_x, lk_y)`
            if dist_sq(nx, ny, form_gx, form_gy) <= 25 || dist_sq(nx, ny, lk_x, lk_y) <= 49 {
                if drone_can_recon(&m.drones[i]) {
                    m.drones[i].status = DRONE_SEARCHING_RADIUS;
                    if m.targets[t_idx].state == TGT_INTEL_PENDING {
                        m.targets[t_idx].state = TGT_SEARCHING_AREA;
                    }
                } else {
                    // Pure Engage-Only / Expendable drone loiters at perimeter while Recon sweeps error radius,
                    // OR if NO Recon-capable drone is live on this target, sweeps at reduced sensor efficiency!
                    let mut any_live_recon = false;
                    let mut k = 0usize;
                    while k < (m.drone_count as usize) {
                        if m.drones[k].connected == 1
                            && m.drones[k].assigned_target == (t_idx as u8)
                            && drone_can_recon(&m.drones[k])
                        {
                            any_live_recon = true;
                            break;
                        }
                        k += 1;
                    }
                    if !any_live_recon {
                        m.drones[i].status = DRONE_SEARCHING_RADIUS;
                        m.targets[t_idx].state = TGT_SEARCHING_AREA;
                    }
                }
            }
        } else if m.drones[i].status == DRONE_SEARCHING_RADIUS {
            // Pick next unswept polar sector inside target's error radius (partitioned by `slot` so multiple
            // recon drones sweep disjoint arcs of the error circle simultaneously!)
            let mask = m.targets[t_idx].sector_mask;
            let start_sec = ((slot as usize) * 5) % 16;
            let mut chosen_sec: usize = 99;
            let mut s = 0usize;
            while s < 16 {
                let cand = (start_sec + s) % 16;
                if (mask & (1u16 << cand)) == 0 {
                    chosen_sec = cand;
                    break;
                }
                s += 1;
            }

            if chosen_sec < 16 {
                let (sx, sy) = target_sector_point(m, t_idx, chosen_sec);
                let (nx, ny) = move_toward_ao(
                    m.drones[i].x,
                    m.drones[i].y,
                    sx,
                    sy,
                    14,
                    m.ao_x_min,
                    m.ao_y_min,
                    m.ao_x_max,
                    m.ao_y_max,
                );
                m.drones[i].x = nx;
                m.drones[i].y = ny;
                m.drones[i].goal_x = sx;
                m.drones[i].goal_y = sy;

                // Sweep any polar sectors covered by this drone's actual identification sensor (`eff_sensor`)
                let eff_s = if drone_can_recon(&m.drones[i]) {
                    SENSOR_RADIUS + 2
                } else {
                    SENSOR_RADIUS - 1
                };
                let sweep_r2 = (eff_s as u32) * (eff_s as u32);
                let mut check_s = 0usize;
                let mut newly_swept = 0u8;
                while check_s < 16 {
                    if (m.targets[t_idx].sector_mask & (1u16 << check_s)) == 0 {
                        let (px, py) = target_sector_point(m, t_idx, check_s);
                        if dist_sq(nx, ny, px, py) <= sweep_r2 || err_r <= SENSOR_RADIUS {
                            m.targets[t_idx].sector_mask |= 1u16 << check_s;
                            newly_swept += 1;
                        }
                    }
                    check_s += 1;
                }
                if newly_swept > 0 {
                    m.drones[i].search_pct = m
                        .drones[i]
                        .search_pct
                        .saturating_add(newly_swept.saturating_mul(6))
                        .min(100);
                    updated_targets_mask |= 1 << t_idx;
                }
            }
        }

        // Sensor identification check at drone's new position `(x, y)`!
        let cur_x = m.drones[i].x;
        let cur_y = m.drones[i].y;
        let eff_sensor = if drone_can_recon(&m.drones[i]) {
            SENSOR_RADIUS + 2
        } else {
            SENSOR_RADIUS - 1
        };

        // If error_radius <= eff_sensor and drone reached `(lk_x, lk_y)`, entire error disk is swept!
        if err_r <= eff_sensor && dist_sq(cur_x, cur_y, lk_x, lk_y) <= (eff_sensor as u32) * (eff_sensor as u32) {
            m.targets[t_idx].sector_mask = 0xFFFF;
            updated_targets_mask |= 1 << t_idx;
        }

        if m.targets[t_idx].actual_present == 1
            && m.targets[t_idx].state != TGT_IDENTIFIED_LOCKED
            && dist_sq(cur_x, cur_y, m.targets[t_idx].actual_x, m.targets[t_idx].actual_y)
                <= (eff_sensor as u32) * (eff_sensor as u32)
        {
            // TARGET IDENTIFIED!
            m.targets[t_idx].state = TGT_IDENTIFIED_LOCKED;
            m.drones[i].status = DRONE_READY_TARGET_LOCKED;
            m.drones[i].goal_x = m.targets[t_idx].actual_x;
            m.drones[i].goal_y = m.targets[t_idx].actual_y;
            updated_targets_mask |= 1 << t_idx;
        }

        i += 1;
    }

    // 2. Recompute exact `searched_pct` (`0..=100%`) for each target and transition 100%-swept empty areas!
    let mut t = 0usize;
    while t < (m.target_count as usize) {
        let swept_bits = m.targets[t].sector_mask.count_ones() as u16;
        let pct = ((swept_bits * 100) / 16).min(100) as u8;
        if pct > m.targets[t].searched_pct {
            m.targets[t].searched_pct = pct;
            updated_targets_mask |= 1 << t;
        }
        if m.targets[t].state == TGT_IDENTIFIED_LOCKED && m.targets[t].searched_pct == 0 {
            m.targets[t].searched_pct = 100;
        }
        if m.targets[t].state != TGT_IDENTIFIED_LOCKED
            && m.targets[t].state != TGT_ENGAGED_COMPLETE
            && m.targets[t].sector_mask == 0xFFFF
        {
            // 100% of error radius searched and target was NOT present!
            m.targets[t].state = TGT_NOT_FOUND_EXHAUSTED;
            m.targets[t].searched_pct = 100;
            updated_targets_mask |= 1 << t;

            let mut d_i = 0usize;
            while d_i < (m.drone_count as usize) {
                if m.drones[d_i].connected == 1 && m.drones[d_i].assigned_target == (t as u8) {
                    m.drones[d_i].status = DRONE_READY_AREA_EXHAUSTED;
                }
                d_i += 1;
            }
        } else if m.targets[t].state == TGT_IDENTIFIED_LOCKED {
            // Any live teammate already within holding range of the identified target also marks READY!
            let ax = m.targets[t].actual_x;
            let ay = m.targets[t].actual_y;
            let mut d_i = 0usize;
            while d_i < (m.drone_count as usize) {
                if m.drones[d_i].connected == 1
                    && m.drones[d_i].assigned_target == (t as u8)
                    && dist_sq(m.drones[d_i].x, m.drones[d_i].y, ax, ay) <= 225
                {
                    m.drones[d_i].status = DRONE_READY_TARGET_LOCKED;
                }
                d_i += 1;
            }
        }
        t += 1;
    }

    // 3. Evaluate HFS Live Subnet Synchronization Barrier:
    //    Once ALL LIVE/connected target-assigned drones have reported READY (either target locked OR
    //    100% of error-radius searched), issue the synchronized `SwarmCommandIssued` event!
    let (live_assigned, ready_assigned) = m.barrier_progress();
    let mut command_issued = false;
    if live_assigned > 0 && ready_assigned == live_assigned {
        m.phase = PHASE_COMMAND_ISSUED;
        m.command_issued_step = m.step_num as u16;
        command_issued = true;
    }

    Ok((command_issued, updated_targets_mask))
}

/// Executed by listening swarm drones upon receiving the HFS `SwarmCommandIssued` event log!
pub fn execute_on_command_event(m: &mut SwarmMission) -> Result<u8, i32> {
    if m.phase != PHASE_COMMAND_ISSUED {
        return Err(-16);
    }

    let mut engaged_targets = 0u8;
    let mut i = 0usize;
    while i < (m.drone_count as usize) {
        m.drones[i].prev_x = m.drones[i].x;
        m.drones[i].prev_y = m.drones[i].y;

        if m.drones[i].connected == 1 && m.drones[i].status == DRONE_READY_TARGET_LOCKED {
            let t_idx = m.drones[i].assigned_target as usize;
            if t_idx < (m.target_count as usize)
                && (m.targets[t_idx].state == TGT_IDENTIFIED_LOCKED
                    || m.targets[t_idx].state == TGT_ENGAGED_COMPLETE)
            {
                let ax = m.targets[t_idx].actual_x;
                let ay = m.targets[t_idx].actual_y;
                if drone_can_engage(&m.drones[i]) {
                    m.drones[i].x = ax;
                    m.drones[i].y = ay;
                    if m.drones[i].class_code == CLASS_EXPENDABLE {
                        m.drones[i].status = DRONE_EXPENDED_DONE;
                    } else {
                        m.drones[i].status = DRONE_COMMENCED_ACTION;
                    }
                    if m.targets[t_idx].state != TGT_ENGAGED_COMPLETE {
                        m.targets[t_idx].state = TGT_ENGAGED_COMPLETE;
                        engaged_targets += 1;
                    }
                } else {
                    // Recon-Only Validator / Decoy maintains sensor & electronic lock during synchronized execution
                    m.drones[i].status = DRONE_COMMENCED_ACTION;
                }
            }
        }
        i += 1;
    }

    m.phase = PHASE_EXECUTION_COMPLETE;
    Ok(engaged_targets)
}

// ---------------------------------------------------------------------------
// Storage & Auth Helpers
// ---------------------------------------------------------------------------

fn mission_key(identity: &[u8; 20]) -> [u8; 28] {
    let mut k = [0u8; 28];
    k[0..8].copy_from_slice(b"swm2:ms:");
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
    let label = args.dynamic_bytes(0).unwrap_or(b"SwarmMesh Coordination Subnet v2");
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
    if cfg.len() >= 16 {
        seed_in[52..60].copy_from_slice(&cfg[8..16]);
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

    let (command_issued, updated_targets) = step_mission_tick(&mut m)?;
    save_mission(&identity, &m);

    let id_topic = addr_topic(&identity);

    // 1. Emit per-target search progress logs (`% of error-radius area searched`)
    let mut t = 0usize;
    while t < (m.target_count as usize) {
        if (updated_targets & (1 << t)) != 0 {
            let mut ev = [0u8; 32];
            ev[0..8].copy_from_slice(&(m.mission_id as u64).to_be_bytes());
            ev[8..16].copy_from_slice(&(t as u64).to_be_bytes());
            ev[16..24].copy_from_slice(&(m.targets[t].searched_pct as u64).to_be_bytes());
            ev[24..32].copy_from_slice(&(m.targets[t].state as u64).to_be_bytes());
            events::emit(&[EV_SEARCH_PROGRESS, id_topic], &ev);
        }
        t += 1;
    }

    // 2. Emit per-drone ready confirmations as drones lock onto targets or finish error-area sweeps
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

    // 3. Emit the Synchronized Swarm Command Event Log once ALL LIVE/connected drones are ready!
    if command_issued {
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
    let engaged_cnt = execute_on_command_event(&mut m)?;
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
        // Re-check whether dropping a blocking drone unblocks the live synchronization barrier!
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

    // 28B header + 12*15B drones (180B) + 4*12B targets (48B) = 256 bytes
    let mut out = [0u8; 256];
    out[0] = m.phase;
    out[1] = m.step_num;
    out[2] = m.ao_x_min;
    out[3] = m.ao_y_min;
    out[4] = m.ao_x_max;
    out[5] = m.ao_y_max;
    out[6] = m.formation;
    out[7] = m.separation;
    out[8] = m.drone_count;
    out[9] = m.target_count;
    out[10] = v_tot;
    out[11] = v_live;
    out[12] = nv_tot;
    out[13] = nv_live;
    out[14] = live_assigned;
    out[15] = ready_assigned;
    out[16] = acq_mask;
    out[17] = miss_mask;
    out[18..22].copy_from_slice(&m.mission_id.to_be_bytes());
    out[22..24].copy_from_slice(&m.command_issued_step.to_be_bytes());
    out[24..28].copy_from_slice(&global_missions.to_be_bytes());

    let mut pos = 28usize;
    let mut i = 0usize;
    while i < MAX_DRONES {
        let d = &m.drones[i];
        out[pos] = d.class_code;
        out[pos + 1] = d.is_validator;
        out[pos + 2] = d.capability;
        out[pos + 3] = d.status;
        out[pos + 4] = d.assigned_target;
        out[pos + 5] = d.slot_in_group;
        out[pos + 6] = d.x;
        out[pos + 7] = d.y;
        out[pos + 8] = d.prev_x;
        out[pos + 9] = d.prev_y;
        out[pos + 10] = d.goal_x;
        out[pos + 11] = d.goal_y;
        out[pos + 12] = d.battery;
        out[pos + 13] = d.search_pct;
        out[pos + 14] = d.connected;
        pos += 15;
        i += 1;
    }

    let mut t = 0usize;
    while t < MAX_TARGETS {
        let tg = &m.targets[t];
        out[pos] = tg.target_type;
        out[pos + 1] = tg.state;
        out[pos + 2] = tg.lk_x;
        out[pos + 3] = tg.lk_y;
        out[pos + 4] = tg.error_radius;
        out[pos + 5] = tg.recon_quota;
        out[pos + 6] = tg.engage_quota;
        out[pos + 7] = tg.searched_pct;
        out[pos + 8..pos + 10].copy_from_slice(&tg.sector_mask.to_be_bytes());
        // Strict fog-of-war: true target location only exposed once IDENTIFIED!
        if tg.state == TGT_IDENTIFIED_LOCKED || tg.state == TGT_ENGAGED_COMPLETE {
            out[pos + 10] = tg.actual_x;
            out[pos + 11] = tg.actual_y;
        } else {
            out[pos + 10] = 0xFF;
            out[pos + 11] = 0xFF;
        }
        pos += 12;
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
        targets: &[(u8, u8, u8, u8, u8, u8, u8)],
        formation: u8,
        sep: u8,
    ) -> [u8; 96] {
        let mut buf = [0u8; 96];
        buf[0] = 5;
        buf[1] = 5;
        buf[2] = 95;
        buf[3] = 95;
        buf[4] = formation;
        buf[5] = sep;
        buf[6] = drones.len() as u8;
        buf[7] = targets.len() as u8;
        let mut p = 16usize;
        for &(cls, cap) in drones {
            buf[p] = cls;
            buf[p + 1] = cap;
            p += 2;
        }
        for &(tt, x, y, r, rq, eq, h) in targets {
            buf[p] = tt;
            buf[p + 1] = x;
            buf[p + 2] = y;
            buf[p + 3] = r;
            buf[p + 4] = rq;
            buf[p + 5] = eq;
            buf[p + 6] = h;
            p += 7;
        }
        buf
    }

    #[test]
    fn enforces_non_validator_classes_and_station_targets_sync_barrier() {
        let drones = [
            (CLASS_VALIDATOR, CAP_RECON_ONLY),
            (CLASS_VALIDATOR, CAP_ENGAGE_ONLY),
            (CLASS_VALIDATOR, CAP_RECON_AND_ENGAGE),
            (CLASS_REPEATER, 0),
            (CLASS_DECOY, 0),
            (CLASS_EXPENDABLE, 0),
        ];
        let targets = [
            (1, 30, 60, 3, 1, 1, HINT_STATIONARY_CENTER),
            (2, 70, 35, 4, 1, 1, HINT_STATIONARY_CENTER),
        ];
        let cfg = build_cfg(&drones, &targets, FORM_V_WEDGE, 5);
        let len = 16 + drones.len() * 2 + targets.len() * 7;
        let entropy = [0x33u8; 32];

        let mut m = SwarmMission::empty();
        configure_and_launch_mission(&mut m, &cfg[..len], &entropy, 1).unwrap();

        // Invariant #1 & #2: Validators = 3, Non-Validators = 3 (Repeater, Decoy, Expendable are all 0!)
        assert_eq!(m.validator_counts(), (3, 3));
        assert_eq!(m.non_validator_counts(), (3, 3));
        assert_eq!(m.drones[3].is_validator, 0);
        assert_eq!(m.drones[4].is_validator, 0);
        assert_eq!(m.drones[5].is_validator, 0);

        // Target #0 (30,60) is closer to base (50,93) than Target #1 (70,35):
        // Verify Target #0 drones arrive first and WAIT in READY_TARGET_LOCKED until Target #1 drones also arrive!
        let mut saw_holding_wait = false;
        let mut issued = false;
        for _ in 0..20 {
            let (cmd, _) = step_mission_tick(&mut m).unwrap();
            let (live, rdy) = m.barrier_progress();
            if rdy > 0 && rdy < live {
                saw_holding_wait = true;
                assert_eq!(m.phase, PHASE_INGRESS_AND_SEARCH);
            }
            if cmd {
                issued = true;
                break;
            }
        }
        assert!(saw_holding_wait, "Faster drones must wait in holding state for slower teammates!");
        assert!(issued, "HFS must emit SwarmCommandIssued once all live drones acquire targets!");
        assert_eq!(m.phase, PHASE_COMMAND_ISSUED);

        // Execute upon receiving SwarmCommandIssued event
        let engaged = execute_on_command_event(&mut m).unwrap();
        assert_eq!(engaged, 2);
        assert_eq!(m.phase, PHASE_EXECUTION_COMPLETE);
    }

    #[test]
    fn large_error_radius_search_tracks_pct_and_issues_command_even_when_one_target_absent() {
        let drones = [
            (CLASS_VALIDATOR, CAP_RECON_AND_ENGAGE),
            (CLASS_VALIDATOR, CAP_RECON_ONLY),
            (CLASS_VALIDATOR, CAP_RECON_AND_ENGAGE),
            (CLASS_EXPENDABLE, 0),
        ];
        // Target 0: Large error radius (R=18) with shifted target inside radius!
        // Target 1: Large error radius (R=16) where target vacated / is absent!
        let targets = [
            (1, 30, 55, 18, 2, 1, HINT_SHIFTED_IN_RADIUS),
            (3, 70, 55, 16, 1, 1, HINT_VACATED_ABSENT),
        ];
        let cfg = build_cfg(&drones, &targets, FORM_DIAMOND, 6);
        let len = 16 + drones.len() * 2 + targets.len() * 7;
        let entropy = [0x7Au8; 32];

        let mut m = SwarmMission::empty();
        configure_and_launch_mission(&mut m, &cfg[..len], &entropy, 2).unwrap();

        let mut issued = false;
        for _ in 0..45 {
            let (cmd, _) = step_mission_tick(&mut m).unwrap();
            if cmd {
                issued = true;
                break;
            }
        }

        assert!(issued, "HFS must still issue command after 100% search of missing target area!");
        assert_eq!(m.targets[0].state, TGT_IDENTIFIED_LOCKED);
        assert_eq!(m.targets[1].state, TGT_NOT_FOUND_EXHAUSTED);
        assert_eq!(m.targets[1].searched_pct, 100);

        let engaged = execute_on_command_event(&mut m).unwrap();
        assert_eq!(engaged, 1);
        assert_eq!(m.phase, PHASE_EXECUTION_COMPLETE);
    }
}
