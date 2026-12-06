//! World Cup PaperUSD (`PUSD`) Live Match Allocation & Demo Settlement Pool (`world_cup_pusd_pool`).
//!
//! Pairs a dedicated `PUSD` (`PaperUSD` — 4-decimal non-monetary demo `AssetLedger` smart contract)
//! with live on-chain telemetry from `lexi_world_cup.wasm`:
//!  - `claimPaperUsd()`: 1-click `+1,000.00 PUSD` demo faucet directly onto the caller's `Identity` HFS.
//!  - `placeMatchAllocation(matchId, marketCode, amountUnits)`: Locks `PUSD` against `LexiWorldCup`'s
//!    live state-conditioned Dixon-Coles probabilities (`Home 90m`, `Draw 90m`, `Away 90m`, `3+ Goals`,
//!    `0-2 Goals`, and Knockout `Home/Away Advance`).
//!  - `closePositionEarly(ticketId)`: Live in-play mark-to-probability early exit in `PUSD`.
//!  - `settleTicket(ticketId)` / `settleMyTickets()`: Settles completed match outcomes into `PUSD`.
//!  - `getAccountOverview(identityAddr)` & `getMatchPoolSummary(matchId)`: O(1) view queries for both
//!    the World Cup forecast desk and the unified SuperLexicon Identity Holdings Pop-Up.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::{require_valid_identity, HFS_TYPE_WORLD_CUP_PUSD_POOL};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

// ─── Constants & Market Codes ────────────────────────────────────────────────

pub const UNIT_SCALE: u64 = 10_000; // 4 decimals: 10,000 = 1.0000 PUSD
pub const FAUCET_GRANT_UNITS: u64 = 10_000_000; // 1,000.0000 PUSD per click
pub const MAX_FAUCET_BALANCE_UNITS: u64 = 1_000_000_000; // 100,000.00 PUSD faucet cap
pub const MIN_ALLOC_UNITS: u64 = 10_000; // 1.00 PUSD min
pub const MAX_ALLOC_UNITS: u64 = 500_000_000; // 50,000.00 PUSD max per ticket

pub const PROB_MIN_BPS: u64 = 200; // 2.00% -> 50.00x max
pub const PROB_MAX_BPS: u64 = 9_700; // 97.00% -> 1.0309x min

pub const MKT_HOME_WIN_90: u8 = 1;
pub const MKT_DRAW_90: u8 = 2;
pub const MKT_AWAY_WIN_90: u8 = 3;
pub const MKT_OVER_25_90: u8 = 4;
pub const MKT_UNDER_25_90: u8 = 5;
pub const MKT_HOME_ADVANCE: u8 = 6;
pub const MKT_AWAY_ADVANCE: u8 = 7;

pub const STATUS_NONE: u8 = 0;
pub const STATUS_LIVE: u8 = 1;
pub const STATUS_WON_PAID: u8 = 2;
pub const STATUS_LOST: u8 = 3;
pub const STATUS_CASHED_OUT: u8 = 4;
pub const STATUS_REFUNDED: u8 = 5;
// View-computed virtual statuses when a live ticket's match has finished on `LexiWorldCup`
pub const STATUS_WON_CLAIMABLE: u8 = 6;
pub const STATUS_LOST_SETTLEABLE: u8 = 7;

pub const LWC_PHASE_UNINITIALIZED: u8 = 0;
pub const LWC_PHASE_FINISHED: u8 = 6;

pub const USER_RING_CAP: usize = 24;
pub const MATCH_POOL_RING_SLOTS: u64 = 64;

// ─── Storage Keys & Events ───────────────────────────────────────────────────

const KEY_INIT: &[u8] = b"wcp:init";
const KEY_ADMIN: &[u8] = b"wcp:adm";
const KEY_ID_REG: &[u8] = b"wcp:idreg";
const KEY_PUSD_LEDGER: &[u8] = b"wcp:pusd";
const KEY_LWC_ADDR: &[u8] = b"wcp:lwc";
const KEY_ESCROW_ID: &[u8] = b"wcp:esc";
const KEY_TICKET_SEQ: &[u8] = b"wcp:tseq";

const EV_INIT: [u8; 32] =
    event_topic("WorldCupPaperPoolInitialized(address,address,address,address)");
const EV_FAUCET: [u8; 32] = event_topic("PaperUsdFaucetClaimed(address,uint64,uint64)");
const EV_PLACED: [u8; 32] =
    event_topic("PaperAllocationPlaced(uint64,uint64,address,uint8,uint64,uint64,uint64)");
const EV_SETTLED: [u8; 32] =
    event_topic("PaperAllocationSettled(uint64,uint64,address,uint8,uint64)");

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

fn u64_topic(v: u64) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[24..32].copy_from_slice(&v.to_be_bytes());
    t
}

fn key_ticket(ticket_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"wcp:tk:")
        .push_u64_be(ticket_id)
}

fn key_user_stats(identity: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"wcp:us:").push(identity)
}

fn key_user_ring(identity: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"wcp:ur:").push(identity)
}

fn key_match_pool(match_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"wcp:mp:")
        .push_u64_be(match_id % MATCH_POOL_RING_SLOTS)
}

// ─── Wire & Storage Structs ──────────────────────────────────────────────────

#[derive(Clone, Copy, Default)]
struct PaperTicket {
    ticket_id: u64,
    match_id: u64,
    tournament_id: u64,
    holder: [u8; 20],
    amount_units: u64,
    projected_payout_units: u64,
    settled_payout_units: u64,
    entry_prob_bps: u16,
    placed_clock_sec: u16,
    market_code: u8,
    status: u8,
    home_team: u8,
    away_team: u8,
    stage_code: u8,
}

impl PaperTicket {
    const BYTE_LEN: usize = 80;

    fn encode(&self) -> [u8; Self::BYTE_LEN] {
        let mut b = [0u8; Self::BYTE_LEN];
        b[0..8].copy_from_slice(&self.ticket_id.to_be_bytes());
        b[8..16].copy_from_slice(&self.match_id.to_be_bytes());
        b[16..24].copy_from_slice(&self.tournament_id.to_be_bytes());
        b[24..44].copy_from_slice(&self.holder);
        b[44..52].copy_from_slice(&self.amount_units.to_be_bytes());
        b[52..60].copy_from_slice(&self.projected_payout_units.to_be_bytes());
        b[60..68].copy_from_slice(&self.settled_payout_units.to_be_bytes());
        b[68..70].copy_from_slice(&self.entry_prob_bps.to_be_bytes());
        b[70..72].copy_from_slice(&self.placed_clock_sec.to_be_bytes());
        b[72] = self.market_code;
        b[73] = self.status;
        b[74] = self.home_team;
        b[75] = self.away_team;
        b[76] = self.stage_code;
        b
    }

    fn decode(b: &[u8; Self::BYTE_LEN]) -> Self {
        let mut holder = [0u8; 20];
        holder.copy_from_slice(&b[24..44]);
        Self {
            ticket_id: u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            match_id: u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            tournament_id: u64::from_be_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
            holder,
            amount_units: u64::from_be_bytes([
                b[44], b[45], b[46], b[47], b[48], b[49], b[50], b[51],
            ]),
            projected_payout_units: u64::from_be_bytes([
                b[52], b[53], b[54], b[55], b[56], b[57], b[58], b[59],
            ]),
            settled_payout_units: u64::from_be_bytes([
                b[60], b[61], b[62], b[63], b[64], b[65], b[66], b[67],
            ]),
            entry_prob_bps: u16::from_be_bytes([b[68], b[69]]),
            placed_clock_sec: u16::from_be_bytes([b[70], b[71]]),
            market_code: b[72],
            status: b[73],
            home_team: b[74],
            away_team: b[75],
            stage_code: b[76],
        }
    }
}

#[derive(Clone, Copy, Default)]
struct UserStats {
    active_escrowed_units: u64,
    lifetime_allocated_units: u64,
    lifetime_paid_out_units: u64,
}

impl UserStats {
    const BYTE_LEN: usize = 24;

    fn load(identity: &[u8; 20]) -> Self {
        let mut raw = [0u8; Self::BYTE_LEN];
        if storage::get_into(key_user_stats(identity).as_slice(), &mut raw) != Some(Self::BYTE_LEN)
        {
            return Self::default();
        }
        Self {
            active_escrowed_units: u64::from_be_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            lifetime_allocated_units: u64::from_be_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            lifetime_paid_out_units: u64::from_be_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        }
    }

    fn save(&self, identity: &[u8; 20]) {
        let mut raw = [0u8; Self::BYTE_LEN];
        raw[0..8].copy_from_slice(&self.active_escrowed_units.to_be_bytes());
        raw[8..16].copy_from_slice(&self.lifetime_allocated_units.to_be_bytes());
        raw[16..24].copy_from_slice(&self.lifetime_paid_out_units.to_be_bytes());
        storage::set(key_user_stats(identity).as_slice(), &raw);
    }
}

#[derive(Clone, Copy, Default)]
struct LwcMatchProbe {
    match_id: u64,
    tournament_id: u64,
    stage_code: u8,
    is_knockout: bool,
    phase: u8,
    home_team: u8,
    away_team: u8,
    reg90_recorded: bool,
    clock_sec: u16,
    score_home: u8,
    score_away: u8,
    pens_home: u8,
    pens_away: u8,
    reg90_home: u8,
    reg90_away: u8,
}

#[derive(Clone, Copy, Default)]
struct LwcForecastProbe {
    match_id: u64,
    p_home_win_90_bps: u16,
    p_draw_90_bps: u16,
    p_away_win_90_bps: u16,
    p_home_advance_bps: u16,
    p_away_advance_bps: u16,
    p_over_25_bps: u16,
    is_danger_state: bool,
}

// ─── Entrypoints ─────────────────────────────────────────────────────────────

hps_entry! {
    "initialize(address,address,address,address)"        => handle_initialize,
    "setWorldCupContract(address)"                       => handle_set_world_cup_contract,
    "claimPaperUsd()"                                    => handle_claim_paper_usd,
    "placeMatchAllocation(uint64,uint64,uint64)"         => handle_place_match_allocation,
    "closePositionEarly(uint64)"                         => handle_close_position_early,
    "settleTicket(uint64)"                               => handle_settle_ticket,
    "settleMyTickets()"                                  => handle_settle_my_tickets,
    "getAccountOverview(address)"                        => handle_get_account_overview,
    "getMatchPoolSummary(uint64)"                        => handle_get_match_pool_summary,
    "pusdLedger()"                                       => handle_pusd_ledger,
    "worldCupContract()"                                 => handle_world_cup_contract,
    "escrowIdentity()"                                   => handle_escrow_identity,
    "identityRegistry()"                                 => handle_identity_registry,
    "hfsType()"                                          => handle_hfs_type,
}

// ─── Cross-Contract Helpers ──────────────────────────────────────────────────

fn ensure_init_and_valid_caller() -> Result<([u8; 20], [u8; 20]), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let reg = storage::get_address(KEY_ID_REG).ok_or(-10)?;
    let caller = context::msg_sender();
    require_valid_identity(&reg, &caller)?;
    Ok((reg, caller))
}

fn call_pusd_balance(ledger: &[u8; 20], holder: &[u8; 20]) -> Result<u64, i32> {
    let cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") }).push_address(holder);
    call::static_call_u64(ledger, cd.as_slice())
}

fn call_pusd_issue(ledger: &[u8; 20], to_identity: &[u8; 20], amount: u64) -> Result<(), i32> {
    let cd = CallEncoder::<96>::new(const { selector("constitutionIssue(address,uint64)") })
        .push_address(to_identity)
        .push_u64(amount);
    let _ = call::call_raw(ledger, cd.as_slice())?;
    Ok(())
}

fn call_pusd_transfer(
    ledger: &[u8; 20],
    from_identity: &[u8; 20],
    to_identity: &[u8; 20],
    amount: u64,
) -> Result<(), i32> {
    if amount == 0 || from_identity == to_identity {
        return Ok(());
    }
    let cd = CallEncoder::<128>::new(const {
        selector("constitutionClearTransfer(address,address,uint64)")
    })
    .push_address(from_identity)
    .push_address(to_identity)
    .push_u64(amount);
    let ok = call::call_bool(ledger, cd.as_slice())?;
    if !ok {
        return Err(-16);
    }
    Ok(())
}

fn pay_from_escrow(
    ledger: &[u8; 20],
    escrow_id: &[u8; 20],
    to_identity: &[u8; 20],
    amount: u64,
) -> Result<(), i32> {
    if amount == 0 || escrow_id == to_identity {
        return Ok(());
    }
    let esc_bal = call_pusd_balance(ledger, escrow_id)?;
    if esc_bal < amount {
        let top_up = (amount - esc_bal).saturating_add(100_000_000); // +10,000 PUSD buffer
        call_pusd_issue(ledger, escrow_id, top_up)?;
    }
    call_pusd_transfer(ledger, escrow_id, to_identity, amount)
}

fn query_lwc_match(lwc_addr: &[u8; 20], match_id: u64) -> Option<LwcMatchProbe> {
    let cd =
        CallEncoder::<64>::new(const { selector("getMatchState(uint64)") }).push_u64(match_id);
    let raw = call::static_call_raw(lwc_addr, cd.as_slice()).ok()?;
    if raw.len() < 64 + 68 {
        return None;
    }
    let p = &raw[64..];
    Some(LwcMatchProbe {
        match_id: u64::from_be_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]),
        tournament_id: u64::from_be_bytes([p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]]),
        stage_code: p[16],
        is_knockout: p[17] != 0,
        phase: p[18],
        home_team: p[19],
        away_team: p[20],
        reg90_recorded: p[23] != 0,
        clock_sec: u16::from_be_bytes([p[28], p[29]]),
        score_home: p[32],
        score_away: p[33],
        pens_home: p[34],
        pens_away: p[35],
        reg90_home: p[66],
        reg90_away: p[67],
    })
}

fn query_lwc_forecast(lwc_addr: &[u8; 20], match_id: u64) -> Option<LwcForecastProbe> {
    let cd = CallEncoder::<64>::new(const { selector("getLiveMatchForecast(uint64)") })
        .push_u64(match_id);
    let raw = call::static_call_raw(lwc_addr, cd.as_slice()).ok()?;
    if raw.len() < 64 + 46 {
        return None;
    }
    let f = &raw[64..];
    Some(LwcForecastProbe {
        match_id: u64::from_be_bytes([f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]]),
        p_home_win_90_bps: u16::from_be_bytes([f[16], f[17]]),
        p_draw_90_bps: u16::from_be_bytes([f[18], f[19]]),
        p_away_win_90_bps: u16::from_be_bytes([f[20], f[21]]),
        p_home_advance_bps: u16::from_be_bytes([f[22], f[23]]),
        p_away_advance_bps: u16::from_be_bytes([f[24], f[25]]),
        p_over_25_bps: u16::from_be_bytes([f[26], f[27]]),
        is_danger_state: f[44] != 0,
    })
}

fn extract_market_prob_bps(fc: &LwcForecastProbe, market_code: u8) -> Option<u16> {
    let raw_bps = match market_code {
        MKT_HOME_WIN_90 => fc.p_home_win_90_bps,
        MKT_DRAW_90 => fc.p_draw_90_bps,
        MKT_AWAY_WIN_90 => fc.p_away_win_90_bps,
        MKT_OVER_25_90 => fc.p_over_25_bps,
        MKT_UNDER_25_90 => 10_000u16.saturating_sub(fc.p_over_25_bps),
        MKT_HOME_ADVANCE => fc.p_home_advance_bps,
        MKT_AWAY_ADVANCE => fc.p_away_advance_bps,
        _ => return None,
    };
    let clamped = (raw_bps as u64).clamp(PROB_MIN_BPS, PROB_MAX_BPS) as u16;
    Some(clamped)
}

/// Evaluates whether a `STATUS_LIVE` ticket has reached resolution against `ms`:
///  - `None` if match is still in play for `market_code`
///  - `Some(true)` if outcome occurred (WON)
///  - `Some(false)` if outcome did not occur (LOST)
fn evaluate_ticket_outcome(ms: &LwcMatchProbe, market_code: u8) -> Option<bool> {
    match market_code {
        MKT_HOME_WIN_90 | MKT_DRAW_90 | MKT_AWAY_WIN_90 | MKT_OVER_25_90 | MKT_UNDER_25_90 => {
            if !ms.reg90_recorded && ms.phase != LWC_PHASE_FINISHED {
                return None;
            }
            let (h, a) = if ms.reg90_recorded {
                (ms.reg90_home, ms.reg90_away)
            } else {
                (ms.score_home, ms.score_away)
            };
            let won = match market_code {
                MKT_HOME_WIN_90 => h > a,
                MKT_DRAW_90 => h == a,
                MKT_AWAY_WIN_90 => a > h,
                MKT_OVER_25_90 => (h as u16 + a as u16) >= 3,
                MKT_UNDER_25_90 => (h as u16 + a as u16) <= 2,
                _ => false,
            };
            Some(won)
        }
        MKT_HOME_ADVANCE | MKT_AWAY_ADVANCE => {
            if ms.phase != LWC_PHASE_FINISHED {
                return None;
            }
            let home_adv = ms.score_home > ms.score_away
                || (ms.score_home == ms.score_away && ms.pens_home >= ms.pens_away);
            Some(if market_code == MKT_HOME_ADVANCE {
                home_adv
            } else {
                !home_adv
            })
        }
        _ => None,
    }
}

// ─── Ticket Ring & Settlement Engine ─────────────────────────────────────────

const RING_BUF_BYTES: usize = 8 + USER_RING_CAP * 8; // 200 bytes: [count: u64][24 * ticket_id]

fn load_user_ring(identity: &[u8; 20]) -> (usize, [u64; USER_RING_CAP]) {
    let mut raw = [0u8; RING_BUF_BYTES];
    let mut ids = [0u64; USER_RING_CAP];
    let n = storage::get_into(key_user_ring(identity).as_slice(), &mut raw).unwrap_or(0);
    if n < 8 {
        return (0, ids);
    }
    let cnt = (u64::from_be_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]) as usize)
        .min(USER_RING_CAP);
    for (i, slot) in ids.iter_mut().enumerate().take(cnt) {
        let o = 8 + i * 8;
        if o + 8 <= n {
            *slot = u64::from_be_bytes([
                raw[o],
                raw[o + 1],
                raw[o + 2],
                raw[o + 3],
                raw[o + 4],
                raw[o + 5],
                raw[o + 6],
                raw[o + 7],
            ]);
        }
    }
    (cnt, ids)
}

fn push_user_ring(identity: &[u8; 20], ticket_id: u64) {
    let (cnt, prev) = load_user_ring(identity);
    let mut next_ids = [0u64; USER_RING_CAP];
    next_ids[0] = ticket_id;
    let copy_n = cnt.min(USER_RING_CAP - 1);
    next_ids[1..1 + copy_n].copy_from_slice(&prev[..copy_n]);
    let next_cnt = (1 + copy_n) as u64;

    let mut raw = [0u8; RING_BUF_BYTES];
    raw[0..8].copy_from_slice(&next_cnt.to_be_bytes());
    for (i, tid) in next_ids.iter().enumerate().take(next_cnt as usize) {
        let o = 8 + i * 8;
        raw[o..o + 8].copy_from_slice(&tid.to_be_bytes());
    }
    storage::set(key_user_ring(identity).as_slice(), &raw);
}

fn load_ticket(ticket_id: u64) -> Option<PaperTicket> {
    if ticket_id == 0 {
        return None;
    }
    let mut raw = [0u8; PaperTicket::BYTE_LEN];
    if storage::get_into(key_ticket(ticket_id).as_slice(), &mut raw) != Some(PaperTicket::BYTE_LEN)
    {
        return None;
    }
    let tk = PaperTicket::decode(&raw);
    if tk.ticket_id == ticket_id {
        Some(tk)
    } else {
        None
    }
}

fn store_ticket(tk: &PaperTicket) {
    storage::set(key_ticket(tk.ticket_id).as_slice(), &tk.encode());
}

fn record_match_pool_volume(match_id: u64, market_code: u8, amount_units: u64) {
    let key = key_match_pool(match_id);
    let mut raw = [0u8; 48];
    let mut cur = [0u64; 6];
    if storage::get_into(key.as_slice(), &mut raw) == Some(48) {
        let stored_mid = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        if stored_mid == match_id {
            for (i, val) in cur.iter_mut().enumerate() {
                let o = i * 8;
                *val = u64::from_be_bytes([
                    raw[o],
                    raw[o + 1],
                    raw[o + 2],
                    raw[o + 3],
                    raw[o + 4],
                    raw[o + 5],
                    raw[o + 6],
                    raw[o + 7],
                ]);
            }
        }
    }
    cur[0] = match_id;
    cur[1] = cur[1].saturating_add(amount_units);
    match market_code {
        MKT_HOME_WIN_90 => cur[2] = cur[2].saturating_add(amount_units),
        MKT_DRAW_90 => cur[3] = cur[3].saturating_add(amount_units),
        MKT_AWAY_WIN_90 => cur[4] = cur[4].saturating_add(amount_units),
        _ => cur[5] = cur[5].saturating_add(amount_units),
    }
    for (i, val) in cur.iter().enumerate() {
        let o = i * 8;
        raw[o..o + 8].copy_from_slice(&val.to_be_bytes());
    }
    storage::set(key.as_slice(), &raw);
}

fn try_settle_single_ticket(
    tk: &mut PaperTicket,
    lwc_addr: &[u8; 20],
    pusd_ledger: &[u8; 20],
    escrow_id: &[u8; 20],
) -> Result<Option<u64>, i32> {
    if tk.status != STATUS_LIVE {
        return Ok(None);
    }

    let (new_status, payout) = match query_lwc_match(lwc_addr, tk.match_id) {
        Some(ms) if ms.match_id == tk.match_id && ms.phase != LWC_PHASE_UNINITIALIZED => {
            match evaluate_ticket_outcome(&ms, tk.market_code) {
                None => return Ok(None), // Match still live!
                Some(true) => (STATUS_WON_PAID, tk.projected_payout_units),
                Some(false) => (STATUS_LOST, 0),
            }
        }
        // Match aged out of `LexiWorldCup` 64-match ring buffer before settlement: refund principal cleanly!
        _ => (STATUS_REFUNDED, tk.amount_units),
    };

    tk.status = new_status;
    tk.settled_payout_units = payout;
    store_ticket(tk);

    let mut st = UserStats::load(&tk.holder);
    st.active_escrowed_units = st.active_escrowed_units.saturating_sub(tk.amount_units);
    if payout > 0 {
        st.lifetime_paid_out_units = st.lifetime_paid_out_units.saturating_add(payout);
        pay_from_escrow(pusd_ledger, escrow_id, &tk.holder, payout)?;
    }
    st.save(&tk.holder);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&tk.match_id.to_be_bytes());
    ev[15] = new_status;
    ev[16..24].copy_from_slice(&payout.to_be_bytes());
    events::emit(
        &[EV_SETTLED, u64_topic(tk.ticket_id), addr_topic(&tk.holder)],
        &ev,
    );

    Ok(Some(payout))
}

fn auto_settle_matured_for_user(
    identity: &[u8; 20],
    lwc_addr: &[u8; 20],
    pusd_ledger: &[u8; 20],
    escrow_id: &[u8; 20],
) -> Result<u64, i32> {
    let (cnt, ids) = load_user_ring(identity);
    let mut total_paid = 0u64;
    for &tid in ids.iter().take(cnt) {
        if let Some(mut tk) = load_ticket(tid) {
            if tk.status == STATUS_LIVE {
                if let Some(p) = try_settle_single_ticket(&mut tk, lwc_addr, pusd_ledger, escrow_id)?
                {
                    total_paid = total_paid.saturating_add(p);
                }
            }
        }
    }
    Ok(total_paid)
}

// ─── Write Handlers ──────────────────────────────────────────────────────────

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-11);
    }
    let id_reg = args.address(0).ok_or(-3)?;
    let pusd_ledger = args.address(1).ok_or(-3)?;
    let lwc_addr = args.address(2).ok_or(-3)?;
    let escrow_id = args.address(3).ok_or(-3)?;

    if id_reg == [0u8; 20]
        || pusd_ledger == [0u8; 20]
        || lwc_addr == [0u8; 20]
        || escrow_id == [0u8; 20]
    {
        return Err(-12);
    }
    require_valid_identity(&id_reg, &escrow_id)?;

    storage::set_u64(KEY_INIT, 1);
    storage::set_address(KEY_ADMIN, &context::msg_sender());
    storage::set_address(KEY_ID_REG, &id_reg);
    storage::set_address(KEY_PUSD_LEDGER, &pusd_ledger);
    storage::set_address(KEY_LWC_ADDR, &lwc_addr);
    storage::set_address(KEY_ESCROW_ID, &escrow_id);

    let mut ev = [0u8; 40];
    ev[0..20].copy_from_slice(&lwc_addr);
    ev[20..40].copy_from_slice(&escrow_id);
    events::emit(
        &[EV_INIT, addr_topic(&id_reg), addr_topic(&pusd_ledger)],
        &ev,
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_set_world_cup_contract(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let admin = storage::get_address(KEY_ADMIN).ok_or(-10)?;
    if context::msg_sender() != admin {
        return Err(-403);
    }
    let next_lwc = args.address(0).ok_or(-3)?;
    if next_lwc == [0u8; 20] {
        return Err(-12);
    }
    storage::set_address(KEY_LWC_ADDR, &next_lwc);
    ret::write_bool(true);
    Ok(())
}

fn handle_claim_paper_usd(_args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_init_and_valid_caller()?;
    let pusd_ledger = storage::get_address(KEY_PUSD_LEDGER).ok_or(-10)?;
    let lwc_addr = storage::get_address(KEY_LWC_ADDR).ok_or(-10)?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;

    let _ = auto_settle_matured_for_user(&caller, &lwc_addr, &pusd_ledger, &escrow_id)?;

    let cur_bal = call_pusd_balance(&pusd_ledger, &caller)?;
    if cur_bal >= MAX_FAUCET_BALANCE_UNITS {
        ret::write_u64_word(cur_bal);
        return Ok(());
    }
    call_pusd_issue(&pusd_ledger, &caller, FAUCET_GRANT_UNITS)?;
    let next_bal = cur_bal.saturating_add(FAUCET_GRANT_UNITS);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&FAUCET_GRANT_UNITS.to_be_bytes());
    ev[8..16].copy_from_slice(&next_bal.to_be_bytes());
    events::emit(&[EV_FAUCET, addr_topic(&caller)], &ev);

    ret::write_u64_word(next_bal);
    Ok(())
}

fn handle_place_match_allocation(args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_init_and_valid_caller()?;
    let req_match_id = args.u64(0).ok_or(-3)?;
    let market_u64 = args.u64(1).ok_or(-3)?;
    let amount_units = args.u64(2).ok_or(-3)?;

    if !(1..=7).contains(&market_u64) {
        return Err(-21);
    }
    let market_code = market_u64 as u8;
    if !(MIN_ALLOC_UNITS..=MAX_ALLOC_UNITS).contains(&amount_units) {
        return Err(-22);
    }

    let pusd_ledger = storage::get_address(KEY_PUSD_LEDGER).ok_or(-10)?;
    let lwc_addr = storage::get_address(KEY_LWC_ADDR).ok_or(-10)?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;
    if caller == escrow_id {
        return Err(-23);
    }

    // Settle any matured tickets first so earlier payouts are immediately spendable
    let _ = auto_settle_matured_for_user(&caller, &lwc_addr, &pusd_ledger, &escrow_id)?;

    let ms = query_lwc_match(&lwc_addr, req_match_id).ok_or(-24)?;
    if ms.match_id == 0
        || ms.phase == LWC_PHASE_UNINITIALIZED
        || ms.phase == LWC_PHASE_FINISHED
        || (req_match_id != 0 && ms.match_id != req_match_id)
    {
        return Err(-25);
    }

    let fc = query_lwc_forecast(&lwc_addr, ms.match_id).ok_or(-26)?;
    if fc.match_id != ms.match_id || fc.is_danger_state {
        return Err(-27); // Pause during spotted penalty kick
    }

    if market_code <= MKT_UNDER_25_90 {
        if ms.reg90_recorded || ms.clock_sec >= 5_280 {
            return Err(-28); // 90m allocation window closes at 88:00
        }
    } else {
        if !ms.is_knockout || ms.clock_sec >= 7_080 {
            return Err(-29); // Advance market requires active knockout tie (< 118:00)
        }
    }

    let prob_bps = extract_market_prob_bps(&fc, market_code).ok_or(-21)?;
    let projected_payout_units = amount_units
        .checked_mul(UNIT_SCALE)
        .ok_or(-15)?
        / (prob_bps as u64);

    // Lock `amount_units` of `PUSD` from `caller` into `escrow_id`
    call_pusd_transfer(&pusd_ledger, &caller, &escrow_id, amount_units)?;

    let ticket_id = storage::get_u64(KEY_TICKET_SEQ) + 1;
    storage::set_u64(KEY_TICKET_SEQ, ticket_id);

    let tk = PaperTicket {
        ticket_id,
        match_id: ms.match_id,
        tournament_id: ms.tournament_id,
        holder: caller,
        amount_units,
        projected_payout_units,
        settled_payout_units: 0,
        entry_prob_bps: prob_bps,
        placed_clock_sec: ms.clock_sec,
        market_code,
        status: STATUS_LIVE,
        home_team: ms.home_team,
        away_team: ms.away_team,
        stage_code: ms.stage_code,
    };
    store_ticket(&tk);
    push_user_ring(&caller, ticket_id);
    record_match_pool_volume(ms.match_id, market_code, amount_units);

    let mut st = UserStats::load(&caller);
    st.active_escrowed_units = st.active_escrowed_units.saturating_add(amount_units);
    st.lifetime_allocated_units = st.lifetime_allocated_units.saturating_add(amount_units);
    st.save(&caller);

    let mut ev = [0u8; 40];
    ev[0..8].copy_from_slice(&ms.match_id.to_be_bytes());
    ev[15] = market_code;
    ev[16..24].copy_from_slice(&(prob_bps as u64).to_be_bytes());
    ev[24..32].copy_from_slice(&amount_units.to_be_bytes());
    ev[32..40].copy_from_slice(&projected_payout_units.to_be_bytes());
    events::emit(&[EV_PLACED, u64_topic(ticket_id), addr_topic(&caller)], &ev);

    ret::write_u64_word(ticket_id);
    Ok(())
}

fn handle_close_position_early(args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_init_and_valid_caller()?;
    let ticket_id = args.u64(0).ok_or(-3)?;
    let mut tk = load_ticket(ticket_id).ok_or(-30)?;
    if tk.holder != caller || tk.status != STATUS_LIVE {
        return Err(-31);
    }

    let pusd_ledger = storage::get_address(KEY_PUSD_LEDGER).ok_or(-10)?;
    let lwc_addr = storage::get_address(KEY_LWC_ADDR).ok_or(-10)?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;

    // If match has already resolved, settle at full resolution instead of early cashout!
    if let Some(paid) = try_settle_single_ticket(&mut tk, &lwc_addr, &pusd_ledger, &escrow_id)? {
        ret::write_u64_word(paid);
        return Ok(());
    }

    let fc = query_lwc_forecast(&lwc_addr, tk.match_id).ok_or(-32)?;
    if fc.match_id != tk.match_id || fc.is_danger_state {
        return Err(-27);
    }
    let live_prob_bps = extract_market_prob_bps(&fc, tk.market_code).ok_or(-21)? as u64;
    let cashout_units = tk
        .projected_payout_units
        .checked_mul(live_prob_bps)
        .ok_or(-15)?
        / UNIT_SCALE;

    tk.status = STATUS_CASHED_OUT;
    tk.settled_payout_units = cashout_units;
    store_ticket(&tk);

    let mut st = UserStats::load(&caller);
    st.active_escrowed_units = st.active_escrowed_units.saturating_sub(tk.amount_units);
    if cashout_units > 0 {
        st.lifetime_paid_out_units = st.lifetime_paid_out_units.saturating_add(cashout_units);
        pay_from_escrow(&pusd_ledger, &escrow_id, &caller, cashout_units)?;
    }
    st.save(&caller);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&tk.match_id.to_be_bytes());
    ev[15] = STATUS_CASHED_OUT;
    ev[16..24].copy_from_slice(&cashout_units.to_be_bytes());
    events::emit(&[EV_SETTLED, u64_topic(ticket_id), addr_topic(&caller)], &ev);

    ret::write_u64_word(cashout_units);
    Ok(())
}

fn handle_settle_ticket(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let ticket_id = args.u64(0).ok_or(-3)?;
    let mut tk = load_ticket(ticket_id).ok_or(-30)?;
    let pusd_ledger = storage::get_address(KEY_PUSD_LEDGER).ok_or(-10)?;
    let lwc_addr = storage::get_address(KEY_LWC_ADDR).ok_or(-10)?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;

    let paid = try_settle_single_ticket(&mut tk, &lwc_addr, &pusd_ledger, &escrow_id)?.unwrap_or(0);
    ret::write_u64_word(paid);
    Ok(())
}

fn handle_settle_my_tickets(_args: &CalldataReader) -> Result<(), i32> {
    let (_reg, caller) = ensure_init_and_valid_caller()?;
    let pusd_ledger = storage::get_address(KEY_PUSD_LEDGER).ok_or(-10)?;
    let lwc_addr = storage::get_address(KEY_LWC_ADDR).ok_or(-10)?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;

    let paid = auto_settle_matured_for_user(&caller, &lwc_addr, &pusd_ledger, &escrow_id)?;
    ret::write_u64_word(paid);
    Ok(())
}

// ─── View Handlers ───────────────────────────────────────────────────────────

fn handle_get_account_overview(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let identity = args.address(0).ok_or(-3)?;
    let pusd_ledger = storage::get_address(KEY_PUSD_LEDGER).ok_or(-10)?;
    let lwc_addr = storage::get_address(KEY_LWC_ADDR).ok_or(-10)?;

    let wallet_bal = if identity == [0u8; 20] {
        0
    } else {
        call_pusd_balance(&pusd_ledger, &identity).unwrap_or(0)
    };
    let st = if identity == [0u8; 20] {
        UserStats::default()
    } else {
        UserStats::load(&identity)
    };
    let (cnt, ids) = if identity == [0u8; 20] {
        (0, [0u64; USER_RING_CAP])
    } else {
        load_user_ring(&identity)
    };

    let mut out = [0u8; 64 + USER_RING_CAP * 72];
    let mut rows = 0usize;
    let mut open_count = 0u16;
    let mut claimable_count = 0u16;
    let mut active_live_escrow = 0u64;
    let mut claimable_units = 0u64;
    let mut live_mark_units = 0u64;

    for &tid in ids.iter().take(cnt) {
        let Some(tk) = load_ticket(tid) else {
            continue;
        };
        let mut eff_status = tk.status;
        let mut live_prob = tk.entry_prob_bps;
        let mut live_or_settled = tk.settled_payout_units;
        let mut score_h = 0u8;
        let mut score_a = 0u8;
        let mut phase = LWC_PHASE_FINISHED;

        if let Some(ms) = query_lwc_match(&lwc_addr, tk.match_id) {
            if ms.match_id == tk.match_id && ms.phase != LWC_PHASE_UNINITIALIZED {
                score_h = ms.score_home;
                score_a = ms.score_away;
                phase = ms.phase;
                if tk.status == STATUS_LIVE {
                    match evaluate_ticket_outcome(&ms, tk.market_code) {
                        Some(true) => {
                            eff_status = STATUS_WON_CLAIMABLE;
                            live_prob = 10_000;
                            live_or_settled = tk.projected_payout_units;
                            claimable_units =
                                claimable_units.saturating_add(tk.projected_payout_units);
                            claimable_count += 1;
                        }
                        Some(false) => {
                            eff_status = STATUS_LOST_SETTLEABLE;
                            live_prob = 0;
                            live_or_settled = 0;
                        }
                        None => {
                            open_count += 1;
                            active_live_escrow = active_live_escrow.saturating_add(tk.amount_units);
                            if let Some(fc) = query_lwc_forecast(&lwc_addr, tk.match_id) {
                                if let Some(pb) = extract_market_prob_bps(&fc, tk.market_code) {
                                    live_prob = pb;
                                }
                            }
                            let mark =
                                (tk.projected_payout_units.saturating_mul(live_prob as u64))
                                    / UNIT_SCALE;
                            live_or_settled = mark;
                            live_mark_units = live_mark_units.saturating_add(mark);
                        }
                    }
                }
            } else if tk.status == STATUS_LIVE {
                eff_status = STATUS_WON_CLAIMABLE;
                live_or_settled = tk.amount_units;
                claimable_units = claimable_units.saturating_add(tk.amount_units);
                claimable_count += 1;
            }
        }

        let off = 64 + rows * 72;
        out[off..off + 8].copy_from_slice(&tk.ticket_id.to_be_bytes());
        out[off + 8..off + 16].copy_from_slice(&tk.match_id.to_be_bytes());
        out[off + 16..off + 24].copy_from_slice(&tk.tournament_id.to_be_bytes());
        out[off + 24..off + 32].copy_from_slice(&tk.amount_units.to_be_bytes());
        out[off + 32..off + 40].copy_from_slice(&tk.projected_payout_units.to_be_bytes());
        out[off + 40..off + 48].copy_from_slice(&live_or_settled.to_be_bytes());
        out[off + 48..off + 50].copy_from_slice(&tk.entry_prob_bps.to_be_bytes());
        out[off + 50..off + 52].copy_from_slice(&live_prob.to_be_bytes());
        out[off + 52..off + 54].copy_from_slice(&tk.placed_clock_sec.to_be_bytes());
        out[off + 54] = tk.market_code;
        out[off + 55] = eff_status;
        out[off + 56] = tk.home_team;
        out[off + 57] = tk.away_team;
        out[off + 58] = tk.stage_code;
        out[off + 59] = score_h;
        out[off + 60] = score_a;
        out[off + 61] = phase;
        rows += 1;
    }

    out[0..8].copy_from_slice(&wallet_bal.to_be_bytes());
    out[8..16].copy_from_slice(&active_live_escrow.to_be_bytes());
    out[16..24].copy_from_slice(&claimable_units.to_be_bytes());
    out[24..32].copy_from_slice(&live_mark_units.to_be_bytes());
    out[32..40].copy_from_slice(&st.lifetime_allocated_units.to_be_bytes());
    out[40..48].copy_from_slice(&st.lifetime_paid_out_units.to_be_bytes());
    out[48..50].copy_from_slice(&open_count.to_be_bytes());
    out[50..52].copy_from_slice(&claimable_count.to_be_bytes());
    out[52..54].copy_from_slice(&(rows as u16).to_be_bytes());

    ret::write_abi_bytes(&out[..64 + rows * 72]);
    Ok(())
}

fn handle_get_match_pool_summary(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let req_mid = args.u64(0).ok_or(-3)?;
    let lwc_addr = storage::get_address(KEY_LWC_ADDR).ok_or(-10)?;
    let match_id = if req_mid == 0 {
        query_lwc_match(&lwc_addr, 0).map(|m| m.match_id).unwrap_or(0)
    } else {
        req_mid
    };

    let mut raw = [0u8; 48];
    if match_id > 0 && storage::get_into(key_match_pool(match_id).as_slice(), &mut raw) == Some(48)
    {
        let stored_mid = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        if stored_mid != match_id {
            raw = [0u8; 48];
            raw[0..8].copy_from_slice(&match_id.to_be_bytes());
        }
    } else {
        raw[0..8].copy_from_slice(&match_id.to_be_bytes());
    }
    ret::write_abi_bytes(&raw);
    Ok(())
}

fn handle_pusd_ledger(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_PUSD_LEDGER).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_world_cup_contract(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_LWC_ADDR).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_escrow_identity(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_ESCROW_ID).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_identity_registry(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_ID_REG).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_hfs_type(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_word(&HFS_TYPE_WORLD_CUP_PUSD_POOL);
    Ok(())
}

// ─── Unit Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::mock;

    const ADMIN_EOA: [u8; 20] = [0x01; 20];
    const ID_REG: [u8; 20] = [0x02; 20];
    const PUSD_LEDGER: [u8; 20] = [0x03; 20];
    const LWC_ADDR: [u8; 20] = [0x04; 20];
    const ESCROW_ID: [u8; 20] = [0x05; 20];
    const POOL_ADDR: [u8; 20] = [0x06; 20];
    const FAN_ID: [u8; 20] = [0x07; 20];

    fn bal_key(holder: &[u8; 20]) -> KeyBuilder<32> {
        KeyBuilder::<32>::new().push(b"mock:bal:").push(holder)
    }

    fn mock_id_reg(cd: &[u8]) -> i32 {
        let (_sel, rd) = CalldataReader::parse(cd).unwrap();
        let who = rd.address(0).unwrap();
        let valid = who == ESCROW_ID || who == FAN_ID;
        ret::write_bool(valid);
        0
    }

    fn mock_pusd_ledger(cd: &[u8]) -> i32 {
        let (sel, rd) = CalldataReader::parse(cd).unwrap();
        if sel == selector("balanceOf(address)") {
            let who = rd.address(0).unwrap();
            let b = storage::get_u64(bal_key(&who).as_slice());
            ret::write_u64_word(b);
            0
        } else if sel == selector("constitutionIssue(address,uint64)") {
            assert_eq!(context::msg_sender(), POOL_ADDR);
            let to = rd.address(0).unwrap();
            let amt = rd.u64(1).unwrap();
            let prev = storage::get_u64(bal_key(&to).as_slice());
            storage::set_u64(bal_key(&to).as_slice(), prev + amt);
            ret::write_u64_word(prev + amt);
            0
        } else if sel == selector("constitutionClearTransfer(address,address,uint64)") {
            assert_eq!(context::msg_sender(), POOL_ADDR);
            let from = rd.address(0).unwrap();
            let to = rd.address(1).unwrap();
            let amt = rd.u64(2).unwrap();
            let pf = storage::get_u64(bal_key(&from).as_slice());
            if pf < amt {
                return -16;
            }
            let pt = storage::get_u64(bal_key(&to).as_slice());
            storage::set_u64(bal_key(&from).as_slice(), pf - amt);
            storage::set_u64(bal_key(&to).as_slice(), pt + amt);
            ret::write_bool(true);
            0
        } else {
            -99
        }
    }

    fn mock_lwc(cd: &[u8]) -> i32 {
        let (sel, _rd) = CalldataReader::parse(cd).unwrap();
        if sel == selector("getMatchState(uint64)") {
            let mut ms = [0u8; 1248];
            let n = storage::get_into(b"mock:ms", &mut ms).unwrap_or(0);
            assert_eq!(n, 1248);
            ret::write_abi_bytes(&ms);
            0
        } else if sel == selector("getLiveMatchForecast(uint64)") {
            let mut fc = [0u8; 48];
            let n = storage::get_into(b"mock:fc", &mut fc).unwrap_or(0);
            assert_eq!(n, 48);
            ret::write_abi_bytes(&fc);
            0
        } else {
            -98
        }
    }

    fn setup_mocks() {
        mock::reset();
        mock::register_hps_with_code_hash(ID_REG, [0x11; 32], mock_id_reg);
        mock::register_hps_with_code_hash(PUSD_LEDGER, [0x22; 32], mock_pusd_ledger);
        mock::register_hps_with_code_hash(LWC_ADDR, [0x33; 32], mock_lwc);
        mock::register_hps_with_code_hash(POOL_ADDR, [0x44; 32], dispatch_calldata);
    }

    fn set_mock_match_and_forecast(
        match_id: u64,
        phase: u8,
        clock_sec: u16,
        reg90_recorded: bool,
        score_h: u8,
        score_a: u8,
        p_home: u16,
        p_draw: u16,
        p_away: u16,
    ) {
        mock::set_self_address(LWC_ADDR);
        let mut ms = [0u8; 1248];
        ms[0..8].copy_from_slice(&match_id.to_be_bytes());
        ms[8..16].copy_from_slice(&1u64.to_be_bytes());
        ms[16] = 1; // Group Stage
        ms[17] = 0;
        ms[18] = phase;
        ms[19] = 8; // Brazil
        ms[20] = 9; // Morocco
        ms[23] = u8::from(reg90_recorded);
        ms[28..30].copy_from_slice(&clock_sec.to_be_bytes());
        ms[32] = score_h;
        ms[33] = score_a;
        ms[66] = score_h;
        ms[67] = score_a;
        storage::set(b"mock:ms", &ms);

        let mut fc = [0u8; 48];
        fc[0..8].copy_from_slice(&match_id.to_be_bytes());
        fc[16..18].copy_from_slice(&p_home.to_be_bytes());
        fc[18..20].copy_from_slice(&p_draw.to_be_bytes());
        fc[20..22].copy_from_slice(&p_away.to_be_bytes());
        fc[26..28].copy_from_slice(&5400u16.to_be_bytes()); // 54.0% Over 2.5
        fc[44] = 0; // safe state
        storage::set(b"mock:fc", &fc);
        mock::set_self_address(POOL_ADDR);
    }

    #[test]
    fn test_pusd_faucet_allocation_early_close_and_fulltime_settlement() {
        setup_mocks();
        set_mock_match_and_forecast(5, 1, 1_200, false, 0, 0, 5000, 2500, 2500);

        mock::set_self_address(POOL_ADDR);
        mock::set_sender(ADMIN_EOA);
        let init_cd = CallEncoder::<164>::new(selector(
            "initialize(address,address,address,address)",
        ))
        .push_address(&ID_REG)
        .push_address(&PUSD_LEDGER)
        .push_address(&LWC_ADDR)
        .push_address(&ESCROW_ID);
        assert_eq!(dispatch_calldata(init_cd.as_slice()), 0);

        // 1. Fan Identity claims +1,000.00 PUSD (`10_000_000` units)
        mock::set_sender(FAN_ID);
        let claim_cd = CallEncoder::<16>::new(selector("claimPaperUsd()"));
        assert_eq!(dispatch_calldata(claim_cd.as_slice()), 0);
        assert_eq!(
            call_pusd_balance(&PUSD_LEDGER, &FAN_ID).unwrap(),
            10_000_000
        );

        // 2. Fan places 100.00 PUSD (`1_000_000` units) on Home 90m Win (`50.00%` -> `200.00 PUSD` payout)
        let place1 = CallEncoder::<100>::new(selector(
            "placeMatchAllocation(uint64,uint64,uint64)",
        ))
        .push_u64(5)
        .push_u64(MKT_HOME_WIN_90 as u64)
        .push_u64(1_000_000);
        assert_eq!(dispatch_calldata(place1.as_slice()), 0);
        assert_eq!(call_pusd_balance(&PUSD_LEDGER, &FAN_ID).unwrap(), 9_000_000);

        // 3. Also place 50.00 PUSD (`500_000` units) on Away 90m Win (`25.00%` -> `200.00 PUSD` payout)
        let place2 = CallEncoder::<100>::new(selector(
            "placeMatchAllocation(uint64,uint64,uint64)",
        ))
        .push_u64(5)
        .push_u64(MKT_AWAY_WIN_90 as u64)
        .push_u64(500_000);
        assert_eq!(dispatch_calldata(place2.as_slice()), 0);
        assert_eq!(call_pusd_balance(&PUSD_LEDGER, &FAN_ID).unwrap(), 8_500_000);

        // 4. Home scores (`1-0` at `55:00`) -> Home Win rises to `75.00%`, Away Win drops to `10.00%`.
        //    Fan closes Ticket #2 early at `10.00%` (`2_000_000 * 1000 / 10_000 = 200_000` = `20.00 PUSD`).
        set_mock_match_and_forecast(5, 2, 3_300, false, 1, 0, 7500, 1500, 1000);
        mock::set_sender(FAN_ID);
        let close_cd = CallEncoder::<48>::new(selector("closePositionEarly(uint64)")).push_u64(2);
        assert_eq!(dispatch_calldata(close_cd.as_slice()), 0);
        assert_eq!(call_pusd_balance(&PUSD_LEDGER, &FAN_ID).unwrap(), 8_700_000);

        // 5. Match finishes `2-0` (`PHASE_FINISHED = 6`, `reg90_recorded = true`).
        //    Check `getAccountOverview` reports `claimableSettledUnits == 2_000_000` BEFORE `settleMyTickets()`!
        set_mock_match_and_forecast(5, LWC_PHASE_FINISHED, 5_520, true, 2, 0, 9700, 200, 100);
        let ov_cd =
            CallEncoder::<48>::new(selector("getAccountOverview(address)")).push_address(&FAN_ID);
        assert_eq!(dispatch_calldata(ov_cd.as_slice()), 0);
        let ret_bytes = mock::take_return_data();
        let payload = &ret_bytes[64..];
        let claimable = u64::from_be_bytes([
            payload[16],
            payload[17],
            payload[18],
            payload[19],
            payload[20],
            payload[21],
            payload[22],
            payload[23],
        ]);
        assert_eq!(claimable, 2_000_000);

        // 6. Settle Ticket #1 (`+200.00 PUSD` = `2_000_000` units paid to `FAN_ID`)!
        mock::set_sender(FAN_ID);
        let settle_cd = CallEncoder::<16>::new(selector("settleMyTickets()"));
        assert_eq!(dispatch_calldata(settle_cd.as_slice()), 0);
        assert_eq!(
            call_pusd_balance(&PUSD_LEDGER, &FAN_ID).unwrap(),
            10_700_000
        ); // 870 + 200 = 1,070.00 PUSD!
    }
}
