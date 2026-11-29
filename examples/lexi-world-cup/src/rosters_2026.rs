//! Unified Lookup Across All 48 Qualified 2026 World Cup Nations (`Groups A..L`).

#![deny(clippy::float_arithmetic)]

use crate::rosters_groups_af::{NationSquad, TEAMS_GROUPS_AF};
use crate::rosters_groups_gl::TEAMS_GROUPS_GL;

pub const NUM_TEAMS: usize = 48;

#[inline]
pub fn get_nation(team_id: u8) -> &'static NationSquad {
    let idx = (team_id as usize) % NUM_TEAMS;
    if idx < 24 {
        &TEAMS_GROUPS_AF[idx]
    } else {
        &TEAMS_GROUPS_GL[idx - 24]
    }
}
