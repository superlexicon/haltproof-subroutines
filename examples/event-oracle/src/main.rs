//! # `event-oracle` (`event_oracle.wasm`) — Bonded M-of-N Byzantine-Resilient Event Oracle HFS
//!
//! Secure, manipulation-resistant on-chain Event Oracle Haltproof Subroutine (`HFS_TYPE_EVENT_ORACLE`)
//! required by `betting-exchange` before any event wager market may be listed:
//! 1. **Verified Bonded Reporter Panels (`3 <= N <= 7`, Strict BFT Majority `quorum_m * 2 > N`)**:
//!    - Every oracle reporter must be an `IdentityRegistry`-verified `Identity` HFS holding at least
//!      `min_reporter_bond` staked collateral on `bondLedger` (`AssetLedger`).
//!    - Assigned collateral locks remain encumbered until the event finalizes.
//! 2. **Byzantine-Resilient Live Probability Feed (Statistical Median + 32-Point History)**:
//!    - While an event's outcome has not yet occurred (`EVENT_STATUS_ACTIVE`), panel reporters
//!      continuously submit probability readings (`submitProbability(eventId, probBps, evidenceHash)`).
//!    - Published probability is aggregated via the **exact statistical median** across all `N`
//!      panel slots (`100..=9900` bps = `1.00%..=99.00%`), preventing rogue minority reporters from
//!      spiking implied odds or fair return-per-dollar on the Betting Exchange.
//! 3. **M-of-N Quorum Outcome Resolution + Dissenting Reporter Slashing**:
//!    - At or after `earliest_resolve_block`, panel reporters attest the final outcome
//!      (`OUTCOME_YES = 1`, `OUTCOME_NO = 2`, `OUTCOME_VOID = 3`).
//!    - Finalizes immediately on unanimous `N-of-N` agreement, or after `challenge_blocks` once at
//!      least `quorum_m` reporters agree. Any dissenting reporter who voted for a conflicting
//!      outcome is automatically slashed, with slashed bond distributed to honest quorum voters.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::require_valid_identity;
use hps_sdk::keccak::keccak256;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const MIN_REPORTERS: usize = 3;
pub const MAX_REPORTERS: usize = 7;
pub const MIN_QUORUM: u8 = 2;

pub const PROB_MIN_BPS: u64 = 100; // 1.00%
pub const PROB_MAX_BPS: u64 = 9_900; // 99.00%
pub const PROB_SCALE_BPS: u64 = 10_000; // 100.00% = $1.00 lot unit
/// Median probability jump (`>= 7.00%`) that automatically stamps `last_shock_block` (e.g. Goal / Red Card / Penalty).
pub const MATERIAL_SHOCK_DELTA_BPS: u64 = 700;

pub const MIN_PROTOCOL_REPORTER_BOND: u64 = 1_000_000; // $100.00 (at 4 decimals)
pub const DEMO_REPORTER_BOND_GRANT: u64 = 5_000_000; // $500.00 demo reporter bond grant

pub const HISTORY_RING_CAP: usize = 32;
pub const MAX_TITLE_LEN: usize = 96;
pub const MAX_CATEGORY_LEN: usize = 32;
pub const MAX_SOURCE_LEN: usize = 160;
pub const MAX_SLICE_LIMIT: u64 = 24;

pub const EVENT_STATUS_NONE: u8 = 0;
pub const EVENT_STATUS_ACTIVE: u8 = 1;
pub const EVENT_STATUS_QUORUM_REACHED: u8 = 2;
pub const EVENT_STATUS_FINALIZED: u8 = 3;

pub const OUTCOME_NONE: u8 = 0;
pub const OUTCOME_YES: u8 = 1;
pub const OUTCOME_NO: u8 = 2;
pub const OUTCOME_VOID: u8 = 3;

pub const ERR_NOT_INITIALIZED: i32 = -10;
pub const ERR_ALREADY_INITIALIZED: i32 = -11;
pub const ERR_INVALID_PARAMS: i32 = -31;
pub const ERR_EVENT_ALREADY_EXISTS: i32 = -32;
pub const ERR_EVENT_NOT_FOUND: i32 = -33;
pub const ERR_INSECURE_PANEL: i32 = -34;
pub const ERR_INSUFFICIENT_BOND: i32 = -35;
pub const ERR_BOND_LOCKED: i32 = -36;
pub const ERR_NOT_PANEL_REPORTER: i32 = -37;
pub const ERR_EVENT_NOT_ACTIVE: i32 = -38;
pub const ERR_TOO_EARLY_TO_RESOLVE: i32 = -39;
pub const ERR_CHALLENGE_WINDOW_OPEN: i32 = -40;
pub const ERR_FAUCET_DEPLETED: i32 = -46;

pub const VERIFICATION_BYTES: usize = 96;
const EVENT_META_FIXED_BYTES: usize = 136;
const REPORTER_SLOT_BYTES: usize = 108;
const REPORTER_ACCT_BYTES: usize = 32;
const HISTORY_ENTRY_BYTES: usize = 16;

static mut VIEW_BUF: [u8; 32_768] = [0u8; 32_768];

const KEY_INIT: &[u8] = b"eo:init";
const KEY_ADMIN: &[u8] = b"eo:admin";
const KEY_REGISTRY: &[u8] = b"eo:reg";
const KEY_BOND_LEDGER: &[u8] = b"eo:bled";
const KEY_BOND_ESCROW: &[u8] = b"eo:besc";
const KEY_TOTAL_STAKED: &[u8] = b"eo:staked";
const KEY_EVENT_COUNT: &[u8] = b"eo:ev_cnt";

const EV_ORACLE_INIT: [u8; 32] =
    event_topic("EventOracleInitialized(address,address,address)");
const EV_BOND_STAKED: [u8; 32] = event_topic("ReporterBondStaked(address,uint64,uint64)");
const EV_BOND_WITHDRAWN: [u8; 32] = event_topic("ReporterBondWithdrawn(address,uint64,uint64)");
const EV_EVENT_REGISTERED: [u8; 32] =
    event_topic("OracleEventRegistered(bytes32,address,uint64,uint64,uint64)");
const EV_PROB_UPDATED: [u8; 32] =
    event_topic("OracleProbabilityUpdated(bytes32,address,uint64,uint64,uint64)");
const EV_OUTCOME_VOTED: [u8; 32] =
    event_topic("OracleOutcomeVoted(bytes32,address,uint64,uint64)");
const EV_EVENT_FINALIZED: [u8; 32] =
    event_topic("OracleEventFinalized(bytes32,uint64,uint64,uint64)");
const EV_MATERIAL_SHOCK: [u8; 32] =
    event_topic("OracleMaterialShock(bytes32,address,uint64,uint64)");

hps_entry! {
    "initialize(address,address,address)" => handle_initialize,
    "claimAndStakeDemoBond()"             => handle_claim_and_stake_demo_bond,
    "stakeReporterBond(uint64)"           => handle_stake_reporter_bond,
    "stakeReporterBondFor(address,uint64)" => handle_stake_reporter_bond_for,
    "withdrawReporterBond(uint64)"        => handle_withdraw_reporter_bond,
    "getReporterBond(address)"            => handle_get_reporter_bond,
    "registerEvent(bytes32,string,string,string,uint64,uint64,uint64,uint64,uint64,bytes)" => handle_register_event,
    "submitProbability(bytes32,uint64,bytes32)" => handle_submit_probability,
    "reportMaterialShock(bytes32,uint64,bytes32)" => handle_report_material_shock,
    "submitOutcomeVote(bytes32,uint64,bytes32)" => handle_submit_outcome_vote,
    "finalizeEventOutcome(bytes32)"       => handle_finalize_event_outcome,
    "getEventVerification(bytes32)"       => handle_get_event_verification,
    "getEventShockBlock(bytes32)"         => handle_get_event_shock_block,
    "getEventDetails(bytes32)"            => handle_get_event_details,
    "getEventsSlice(uint64,uint64)"       => handle_get_events_slice,
    "eventCount()"                        => handle_event_count,
    "totalStakedBonds()"                  => handle_total_staked_bonds,
    "identityRegistry()"                  => handle_identity_registry,
    "bondLedger()"                        => handle_bond_ledger,
    "bondEscrowIdentity()"                => handle_bond_escrow_identity,
}

#[derive(Clone, Copy, Default)]
struct ReporterAccount {
    staked_bond: u64,
    active_locks: u64,
    slashed_count: u64,
    honest_resolved: u64,
}

#[derive(Clone, Copy)]
struct EventMeta {
    status: u8,
    reporter_count: u8,
    quorum_m: u8,
    final_outcome: u8,
    tentative_outcome: u8,
    confidence_bps: u16,
    creator: [u8; 20],
    current_prob_bps: u64,
    prob_seq: u64,
    last_prob_block: u64,
    earliest_resolve_block: u64,
    finalized_block: u64,
    min_reporter_bond: u64,
    total_bonded_units: u64,
    challenge_blocks: u64,
    quorum_block: u64,
    history_total: u64,
    last_shock_block: u64,
    last_shock_kind: u8,
}

#[derive(Clone, Copy)]
struct ReporterSlot {
    reporter: [u8; 20],
    prob_bps: u64,
    prob_block: u64,
    evidence_hash: [u8; 32],
    vote_outcome: u8,
    proof_hash: [u8; 32],
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

#[inline]
pub fn implied_net_return_bps(prob_bps: u64) -> u64 {
    let p = prob_bps.clamp(PROB_MIN_BPS, PROB_MAX_BPS);
    ((PROB_SCALE_BPS - p) * PROB_SCALE_BPS) / p
}

#[inline]
pub fn implied_gross_payout_bps(prob_bps: u64) -> u64 {
    let p = prob_bps.clamp(PROB_MIN_BPS, PROB_MAX_BPS);
    (PROB_SCALE_BPS * PROB_SCALE_BPS) / p
}

fn reporter_acct_key(who: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"eo:rep:").push(who)
}

fn event_idx_key(idx: u64) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"eo:idx:").push_u64_be(idx)
}

fn event_meta_key(event_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"eo:ev:").push(event_id)
}

fn event_strings_key(event_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"eo:str:").push(event_id)
}

fn event_slot_key(event_id: &[u8; 32], slot: u8) -> KeyBuilder<56> {
    KeyBuilder::<56>::new()
        .push(b"eo:slt:")
        .push(event_id)
        .push(&[slot])
}

fn event_hist_key(event_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"eo:hst:").push(event_id)
}

fn load_reporter_acct(who: &[u8; 20]) -> ReporterAccount {
    let k = reporter_acct_key(who);
    let mut b = [0u8; REPORTER_ACCT_BYTES];
    match storage::get_into(k.as_slice(), &mut b) {
        Some(n) if n >= REPORTER_ACCT_BYTES => ReporterAccount {
            staked_bond: u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            active_locks: u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            slashed_count: u64::from_be_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
            honest_resolved: u64::from_be_bytes([
                b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31],
            ]),
        },
        _ => ReporterAccount::default(),
    }
}

fn store_reporter_acct(who: &[u8; 20], acct: &ReporterAccount) {
    let k = reporter_acct_key(who);
    let mut b = [0u8; REPORTER_ACCT_BYTES];
    b[0..8].copy_from_slice(&acct.staked_bond.to_be_bytes());
    b[8..16].copy_from_slice(&acct.active_locks.to_be_bytes());
    b[16..24].copy_from_slice(&acct.slashed_count.to_be_bytes());
    b[24..32].copy_from_slice(&acct.honest_resolved.to_be_bytes());
    storage::set(k.as_slice(), &b);
}

fn store_event_meta(event_id: &[u8; 32], m: &EventMeta) {
    let k = event_meta_key(event_id);
    let mut b = [0u8; EVENT_META_FIXED_BYTES];
    b[0] = m.status;
    b[1] = m.reporter_count;
    b[2] = m.quorum_m;
    b[3] = m.final_outcome;
    b[4] = m.tentative_outcome;
    b[6..8].copy_from_slice(&m.confidence_bps.to_be_bytes());
    b[8..28].copy_from_slice(&m.creator);
    b[32..40].copy_from_slice(&m.current_prob_bps.to_be_bytes());
    b[40..48].copy_from_slice(&m.prob_seq.to_be_bytes());
    b[48..56].copy_from_slice(&m.last_prob_block.to_be_bytes());
    b[56..64].copy_from_slice(&m.earliest_resolve_block.to_be_bytes());
    b[64..72].copy_from_slice(&m.finalized_block.to_be_bytes());
    b[72..80].copy_from_slice(&m.min_reporter_bond.to_be_bytes());
    b[80..88].copy_from_slice(&m.total_bonded_units.to_be_bytes());
    b[88..96].copy_from_slice(&m.challenge_blocks.to_be_bytes());
    b[96..104].copy_from_slice(&m.quorum_block.to_be_bytes());
    b[104..112].copy_from_slice(&m.history_total.to_be_bytes());
    b[112..120].copy_from_slice(&m.last_shock_block.to_be_bytes());
    b[120] = m.last_shock_kind;
    storage::set(k.as_slice(), &b);
}

fn load_event_meta(event_id: &[u8; 32]) -> Option<EventMeta> {
    let k = event_meta_key(event_id);
    let mut b = [0u8; EVENT_META_FIXED_BYTES];
    if storage::get_into(k.as_slice(), &mut b)? < EVENT_META_FIXED_BYTES {
        return None;
    }
    if b[0] == EVENT_STATUS_NONE {
        return None;
    }
    let mut creator = [0u8; 20];
    creator.copy_from_slice(&b[8..28]);
    Some(EventMeta {
        status: b[0],
        reporter_count: b[1],
        quorum_m: b[2],
        final_outcome: b[3],
        tentative_outcome: b[4],
        confidence_bps: u16::from_be_bytes([b[6], b[7]]),
        creator,
        current_prob_bps: u64::from_be_bytes([
            b[32], b[33], b[34], b[35], b[36], b[37], b[38], b[39],
        ]),
        prob_seq: u64::from_be_bytes([b[40], b[41], b[42], b[43], b[44], b[45], b[46], b[47]]),
        last_prob_block: u64::from_be_bytes([
            b[48], b[49], b[50], b[51], b[52], b[53], b[54], b[55],
        ]),
        earliest_resolve_block: u64::from_be_bytes([
            b[56], b[57], b[58], b[59], b[60], b[61], b[62], b[63],
        ]),
        finalized_block: u64::from_be_bytes([
            b[64], b[65], b[66], b[67], b[68], b[69], b[70], b[71],
        ]),
        min_reporter_bond: u64::from_be_bytes([
            b[72], b[73], b[74], b[75], b[76], b[77], b[78], b[79],
        ]),
        total_bonded_units: u64::from_be_bytes([
            b[80], b[81], b[82], b[83], b[84], b[85], b[86], b[87],
        ]),
        challenge_blocks: u64::from_be_bytes([
            b[88], b[89], b[90], b[91], b[92], b[93], b[94], b[95],
        ]),
        quorum_block: u64::from_be_bytes([
            b[96], b[97], b[98], b[99], b[100], b[101], b[102], b[103],
        ]),
        history_total: u64::from_be_bytes([
            b[104], b[105], b[106], b[107], b[108], b[109], b[110], b[111],
        ]),
        last_shock_block: u64::from_be_bytes([
            b[112], b[113], b[114], b[115], b[116], b[117], b[118], b[119],
        ]),
        last_shock_kind: b[120],
    })
}

fn store_reporter_slot(event_id: &[u8; 32], slot_idx: u8, s: &ReporterSlot) {
    let k = event_slot_key(event_id, slot_idx);
    let mut b = [0u8; REPORTER_SLOT_BYTES];
    b[0..20].copy_from_slice(&s.reporter);
    b[20..28].copy_from_slice(&s.prob_bps.to_be_bytes());
    b[28..36].copy_from_slice(&s.prob_block.to_be_bytes());
    b[36..68].copy_from_slice(&s.evidence_hash);
    b[68] = s.vote_outcome;
    b[76..108].copy_from_slice(&s.proof_hash);
    storage::set(k.as_slice(), &b);
}

fn load_reporter_slot(event_id: &[u8; 32], slot_idx: u8) -> Option<ReporterSlot> {
    let k = event_slot_key(event_id, slot_idx);
    let mut b = [0u8; REPORTER_SLOT_BYTES];
    if storage::get_into(k.as_slice(), &mut b)? < REPORTER_SLOT_BYTES {
        return None;
    }
    let mut reporter = [0u8; 20];
    reporter.copy_from_slice(&b[0..20]);
    let mut evidence_hash = [0u8; 32];
    evidence_hash.copy_from_slice(&b[36..68]);
    let mut proof_hash = [0u8; 32];
    proof_hash.copy_from_slice(&b[76..108]);
    Some(ReporterSlot {
        reporter,
        prob_bps: u64::from_be_bytes([b[20], b[21], b[22], b[23], b[24], b[25], b[26], b[27]]),
        prob_block: u64::from_be_bytes([b[28], b[29], b[30], b[31], b[32], b[33], b[34], b[35]]),
        evidence_hash,
        vote_outcome: b[68],
        proof_hash,
    })
}

fn push_history_point(event_id: &[u8; 32], m: &mut EventMeta, blk: u64, prob_bps: u64) {
    let k = event_hist_key(event_id);
    let mut raw = [0u8; HISTORY_RING_CAP * HISTORY_ENTRY_BYTES];
    let _ = storage::get_into(k.as_slice(), &mut raw);
    let write_slot = (m.history_total as usize) % HISTORY_RING_CAP;
    let off = write_slot * HISTORY_ENTRY_BYTES;
    raw[off..off + 8].copy_from_slice(&blk.to_be_bytes());
    raw[off + 8..off + 16].copy_from_slice(&prob_bps.to_be_bytes());
    m.history_total = m.history_total.saturating_add(1);
    let stored_pts = (m.history_total as usize).min(HISTORY_RING_CAP);
    let save_bytes = if m.history_total as usize >= HISTORY_RING_CAP {
        HISTORY_RING_CAP * HISTORY_ENTRY_BYTES
    } else {
        stored_pts * HISTORY_ENTRY_BYTES
    };
    storage::set(k.as_slice(), &raw[..save_bytes]);
}

fn read_ordered_history(
    event_id: &[u8; 32],
    history_total: u64,
    out: &mut [(u64, u64); HISTORY_RING_CAP],
) -> usize {
    if history_total == 0 {
        return 0;
    }
    let k = event_hist_key(event_id);
    let mut raw = [0u8; HISTORY_RING_CAP * HISTORY_ENTRY_BYTES];
    let Some(nbytes) = storage::get_into(k.as_slice(), &mut raw) else {
        return 0;
    };
    let count = (history_total as usize)
        .min(HISTORY_RING_CAP)
        .min(nbytes / HISTORY_ENTRY_BYTES);
    let start_idx = if (history_total as usize) > HISTORY_RING_CAP {
        (history_total as usize) % HISTORY_RING_CAP
    } else {
        0
    };
    let mut i = 0usize;
    while i < count {
        let slot = (start_idx + i) % HISTORY_RING_CAP;
        let off = slot * HISTORY_ENTRY_BYTES;
        let blk = u64::from_be_bytes([
            raw[off],
            raw[off + 1],
            raw[off + 2],
            raw[off + 3],
            raw[off + 4],
            raw[off + 5],
            raw[off + 6],
            raw[off + 7],
        ]);
        let p = u64::from_be_bytes([
            raw[off + 8],
            raw[off + 9],
            raw[off + 10],
            raw[off + 11],
            raw[off + 12],
            raw[off + 13],
            raw[off + 14],
            raw[off + 15],
        ]);
        out[i] = (blk, p);
        i += 1;
    }
    count
}

fn encode_verification_bytes(meta: Option<&EventMeta>, out: &mut [u8; VERIFICATION_BYTES]) {
    *out = [0u8; VERIFICATION_BYTES];
    let Some(m) = meta else {
        return;
    };
    out[0] = 1; // exists
    out[1] = m.status;
    out[2] = m.reporter_count;
    out[3] = m.quorum_m;
    out[4] = m.final_outcome;
    out[5] = m.tentative_outcome;
    out[6..8].copy_from_slice(&m.confidence_bps.to_be_bytes());
    out[8..16].copy_from_slice(&m.current_prob_bps.to_be_bytes());
    out[16..24].copy_from_slice(&implied_net_return_bps(m.current_prob_bps).to_be_bytes());
    out[24..32].copy_from_slice(&implied_gross_payout_bps(m.current_prob_bps).to_be_bytes());
    out[32..40].copy_from_slice(&m.prob_seq.to_be_bytes());
    out[40..48].copy_from_slice(&m.last_prob_block.to_be_bytes());
    out[48..56].copy_from_slice(&m.earliest_resolve_block.to_be_bytes());
    out[56..64].copy_from_slice(&m.finalized_block.to_be_bytes());
    out[64..72].copy_from_slice(&m.min_reporter_bond.to_be_bytes());
    out[72..80].copy_from_slice(&m.total_bonded_units.to_be_bytes());
    out[88..96].copy_from_slice(&m.quorum_block.to_be_bytes());
    out[80..88].copy_from_slice(&m.challenge_blocks.to_be_bytes());
}

fn ensure_initialized_and_valid_caller() -> Result<([u8; 20], [u8; 20]), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_NOT_INITIALIZED);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(ERR_NOT_INITIALIZED)?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;
    Ok((registry, caller))
}

fn call_dex_transfer(
    ledger: &[u8; 20],
    from_identity: &[u8; 20],
    to_identity: &[u8; 20],
    amount: u64,
) -> Result<(), i32> {
    if amount == 0 || from_identity == to_identity {
        return Ok(());
    }
    let cd = CallEncoder::<128>::new(const { selector("dexTransfer(address,address,uint64)") })
        .push_address(from_identity)
        .push_address(to_identity)
        .push_u64(amount);
    let ok = call::call_bool(ledger, cd.as_slice())?;
    if !ok {
        return Err(-16);
    }
    Ok(())
}

fn call_balance_of(ledger: &[u8; 20], holder: &[u8; 20]) -> Result<u64, i32> {
    let cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") }).push_address(holder);
    call::static_call_u64(ledger, cd.as_slice())
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(ERR_ALREADY_INITIALIZED);
    }
    let registry = args.address(0).ok_or(-3)?;
    let bond_ledger = args.address(1).ok_or(-3)?;
    let bond_escrow = args.address(2).ok_or(-3)?;
    if registry == [0u8; 20] || bond_ledger == [0u8; 20] || bond_escrow == [0u8; 20] {
        return Err(ERR_INVALID_PARAMS);
    }
    require_valid_identity(&registry, &bond_escrow)?;

    let admin = context::msg_sender();
    storage::set_address(KEY_ADMIN, &admin);
    storage::set_address(KEY_REGISTRY, &registry);
    storage::set_address(KEY_BOND_LEDGER, &bond_ledger);
    storage::set_address(KEY_BOND_ESCROW, &bond_escrow);
    storage::set_u64(KEY_INIT, 1);

    events::emit(
        &[
            EV_ORACLE_INIT,
            addr_topic(&registry),
            addr_topic(&bond_ledger),
            addr_topic(&bond_escrow),
        ],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

/// 1-click demo onboarding for Oracle Reporters: allocates `DEMO_REPORTER_BOND_GRANT` from the
/// unencumbered liquidity pool of `bondEscrowIdentity` (`balanceOf(escrow) - total_staked`) into
/// the caller's staked reporter bond balance without touching locked reporter collateral.
fn handle_claim_and_stake_demo_bond(_args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    if caller == escrow {
        return Err(ERR_INVALID_PARAMS);
    }
    let ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    let escrow_bal = call_balance_of(&ledger, &escrow)?;
    let total_staked = storage::get_u64(KEY_TOTAL_STAKED);
    let free_pool = escrow_bal.saturating_sub(total_staked);
    if free_pool < DEMO_REPORTER_BOND_GRANT {
        return Err(ERR_FAUCET_DEPLETED);
    }

    let mut acct = load_reporter_acct(&caller);
    acct.staked_bond = acct
        .staked_bond
        .checked_add(DEMO_REPORTER_BOND_GRANT)
        .ok_or(-15)?;
    store_reporter_acct(&caller, &acct);
    storage::set_u64(
        KEY_TOTAL_STAKED,
        total_staked
            .checked_add(DEMO_REPORTER_BOND_GRANT)
            .ok_or(-15)?,
    );

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&DEMO_REPORTER_BOND_GRANT.to_be_bytes());
    ev[8..16].copy_from_slice(&acct.staked_bond.to_be_bytes());
    events::emit(&[EV_BOND_STAKED, addr_topic(&caller)], &ev);
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

fn handle_stake_reporter_bond(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let amount = args.u64(0).ok_or(-3)?;
    if amount == 0 {
        return Err(ERR_INVALID_PARAMS);
    }
    let escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    if caller == escrow {
        return Err(ERR_INVALID_PARAMS);
    }
    let ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    call_dex_transfer(&ledger, &caller, &escrow, amount)?;

    let mut acct = load_reporter_acct(&caller);
    acct.staked_bond = acct.staked_bond.checked_add(amount).ok_or(-15)?;
    store_reporter_acct(&caller, &acct);

    let total_staked = storage::get_u64(KEY_TOTAL_STAKED)
        .checked_add(amount)
        .ok_or(-15)?;
    storage::set_u64(KEY_TOTAL_STAKED, total_staked);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&amount.to_be_bytes());
    ev[8..16].copy_from_slice(&acct.staked_bond.to_be_bytes());
    events::emit(&[EV_BOND_STAKED, addr_topic(&caller)], &ev);
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

fn handle_stake_reporter_bond_for(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let beneficiary = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    if amount == 0 || beneficiary == [0u8; 20] {
        return Err(ERR_INVALID_PARAMS);
    }
    let escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    if caller == escrow || beneficiary == escrow {
        return Err(ERR_INVALID_PARAMS);
    }
    require_valid_identity(&registry, &beneficiary)?;
    let ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    call_dex_transfer(&ledger, &caller, &escrow, amount)?;

    let mut acct = load_reporter_acct(&beneficiary);
    acct.staked_bond = acct.staked_bond.checked_add(amount).ok_or(-15)?;
    store_reporter_acct(&beneficiary, &acct);

    let total_staked = storage::get_u64(KEY_TOTAL_STAKED)
        .checked_add(amount)
        .ok_or(-15)?;
    storage::set_u64(KEY_TOTAL_STAKED, total_staked);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&amount.to_be_bytes());
    ev[8..16].copy_from_slice(&acct.staked_bond.to_be_bytes());
    events::emit(&[EV_BOND_STAKED, addr_topic(&beneficiary)], &ev);
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

fn handle_withdraw_reporter_bond(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let amount = args.u64(0).ok_or(-3)?;
    if amount == 0 {
        return Err(ERR_INVALID_PARAMS);
    }
    let mut acct = load_reporter_acct(&caller);
    if acct.active_locks > 0 {
        return Err(ERR_BOND_LOCKED);
    }
    if acct.staked_bond < amount {
        return Err(ERR_INSUFFICIENT_BOND);
    }

    let escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    let ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    call_dex_transfer(&ledger, &escrow, &caller, amount)?;

    acct.staked_bond -= amount;
    store_reporter_acct(&caller, &acct);
    storage::set_u64(
        KEY_TOTAL_STAKED,
        storage::get_u64(KEY_TOTAL_STAKED).saturating_sub(amount),
    );

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&amount.to_be_bytes());
    ev[8..16].copy_from_slice(&acct.staked_bond.to_be_bytes());
    events::emit(&[EV_BOND_WITHDRAWN, addr_topic(&caller)], &ev);
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

fn handle_get_reporter_bond(args: &CalldataReader) -> Result<(), i32> {
    let who = args.address(0).ok_or(-3)?;
    let acct = load_reporter_acct(&who);
    let mut b = [0u8; REPORTER_ACCT_BYTES];
    b[0..8].copy_from_slice(&acct.staked_bond.to_be_bytes());
    b[8..16].copy_from_slice(&acct.active_locks.to_be_bytes());
    b[16..24].copy_from_slice(&acct.slashed_count.to_be_bytes());
    b[24..32].copy_from_slice(&acct.honest_resolved.to_be_bytes());
    ret::write_abi_bytes(&b);
    Ok(())
}

fn handle_register_event(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let event_id = args.bytes32(0).ok_or(-3)?;
    let title = args.dynamic_bytes(1).ok_or(-3)?;
    let category = args.dynamic_bytes(2).ok_or(-3)?;
    let source_spec = args.dynamic_bytes(3).ok_or(-3)?;
    let earliest_resolve_block = args.u64(4).ok_or(-3)?;
    let initial_prob_bps = args.u64(5).ok_or(-3)?;
    let quorum_m_u64 = args.u64(6).ok_or(-3)?;
    let min_reporter_bond = args.u64(7).ok_or(-3)?;
    let challenge_blocks = args.u64(8).ok_or(-3)?;
    let reporters_packed = args.dynamic_bytes(9).ok_or(-3)?;

    if event_id == [0u8; 32]
        || title.is_empty()
        || !(PROB_MIN_BPS..=PROB_MAX_BPS).contains(&initial_prob_bps)
        || min_reporter_bond < MIN_PROTOCOL_REPORTER_BOND
        || challenge_blocks > 256
    {
        return Err(ERR_INVALID_PARAMS);
    }
    if load_event_meta(&event_id).is_some() {
        return Err(ERR_EVENT_ALREADY_EXISTS);
    }

    let current_block = context::block_number();
    if earliest_resolve_block <= current_block {
        return Err(ERR_INVALID_PARAMS);
    }

    if reporters_packed.len() % 20 != 0 {
        return Err(ERR_INSECURE_PANEL);
    }
    let rep_n = reporters_packed.len() / 20;
    if !(MIN_REPORTERS..=MAX_REPORTERS).contains(&rep_n) {
        return Err(ERR_INSECURE_PANEL);
    }
    let quorum_m = quorum_m_u64 as u8;
    // Strict Byzantine majority quorum: `quorum_m >= 2` AND `quorum_m * 2 > rep_n`
    if quorum_m < MIN_QUORUM
        || (quorum_m as usize) > rep_n
        || (quorum_m as usize) * 2 <= rep_n
    {
        return Err(ERR_INSECURE_PANEL);
    }

    let escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    let mut reps = [[0u8; 20]; MAX_REPORTERS];
    let mut total_bonded_units = 0u64;
    let mut i = 0usize;
    while i < rep_n {
        let mut r = [0u8; 20];
        r.copy_from_slice(&reporters_packed[i * 20..(i + 1) * 20]);
        if r == [0u8; 20] || r == escrow {
            return Err(ERR_INSECURE_PANEL);
        }
        // Reject duplicate reporter Identities
        let mut j = 0usize;
        while j < i {
            if reps[j] == r {
                return Err(ERR_INSECURE_PANEL);
            }
            j += 1;
        }
        require_valid_identity(&registry, &r)?;
        let acct = load_reporter_acct(&r);
        if acct.staked_bond < min_reporter_bond {
            return Err(ERR_INSUFFICIENT_BOND);
        }
        total_bonded_units = total_bonded_units.saturating_add(acct.staked_bond);
        reps[i] = r;
        i += 1;
    }

    let genesis_ev = const { keccak256(b"GENESIS_ORACLE_CONSENSUS") };
    i = 0;
    while i < rep_n {
        let mut acct = load_reporter_acct(&reps[i]);
        acct.active_locks = acct.active_locks.saturating_add(1);
        store_reporter_acct(&reps[i], &acct);

        let slot = ReporterSlot {
            reporter: reps[i],
            prob_bps: initial_prob_bps,
            prob_block: current_block,
            evidence_hash: genesis_ev,
            vote_outcome: OUTCOME_NONE,
            proof_hash: [0u8; 32],
        };
        store_reporter_slot(&event_id, i as u8, &slot);
        i += 1;
    }

    let t_len = title.len().min(MAX_TITLE_LEN);
    let c_len = category.len().min(MAX_CATEGORY_LEN);
    let s_len = source_spec.len().min(MAX_SOURCE_LEN);
    let mut str_blob = [0u8; 6 + MAX_TITLE_LEN + MAX_CATEGORY_LEN + MAX_SOURCE_LEN];
    str_blob[0..2].copy_from_slice(&(t_len as u16).to_be_bytes());
    str_blob[2..4].copy_from_slice(&(c_len as u16).to_be_bytes());
    str_blob[4..6].copy_from_slice(&(s_len as u16).to_be_bytes());
    let mut pos = 6usize;
    str_blob[pos..pos + t_len].copy_from_slice(&title[..t_len]);
    pos += t_len;
    str_blob[pos..pos + c_len].copy_from_slice(&category[..c_len]);
    pos += c_len;
    str_blob[pos..pos + s_len].copy_from_slice(&source_spec[..s_len]);
    pos += s_len;
    storage::set(event_strings_key(&event_id).as_slice(), &str_blob[..pos]);

    let mut meta = EventMeta {
        status: EVENT_STATUS_ACTIVE,
        reporter_count: rep_n as u8,
        quorum_m,
        final_outcome: OUTCOME_NONE,
        tentative_outcome: OUTCOME_NONE,
        confidence_bps: 10_000,
        creator: caller,
        current_prob_bps: initial_prob_bps,
        prob_seq: 1,
        last_prob_block: current_block,
        earliest_resolve_block,
        finalized_block: 0,
        min_reporter_bond,
        total_bonded_units,
        challenge_blocks,
        quorum_block: 0,
        history_total: 0,
        last_shock_block: 0,
        last_shock_kind: 0,
    };
    push_history_point(&event_id, &mut meta, current_block, initial_prob_bps);
    store_event_meta(&event_id, &meta);

    let idx = storage::get_u64(KEY_EVENT_COUNT);
    storage::set(event_idx_key(idx).as_slice(), &event_id);
    storage::set_u64(KEY_EVENT_COUNT, idx + 1);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(rep_n as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&(quorum_m as u64).to_be_bytes());
    ev[16..24].copy_from_slice(&initial_prob_bps.to_be_bytes());
    events::emit(&[EV_EVENT_REGISTERED, event_id, addr_topic(&caller)], &ev);

    ret::write_bool(true);
    Ok(())
}

/// Compute exact Byzantine-resilient statistical median and confidence across `N` reporter readings.
fn compute_panel_median_and_confidence(readings: &[u64; MAX_REPORTERS], n: usize) -> (u64, u16) {
    let mut sorted = [0u64; MAX_REPORTERS];
    let mut i = 0usize;
    while i < n {
        let v = readings[i].clamp(PROB_MIN_BPS, PROB_MAX_BPS);
        let mut j = i;
        while j > 0 && sorted[j - 1] > v {
            sorted[j] = sorted[j - 1];
            j -= 1;
        }
        sorted[j] = v;
        i += 1;
    }
    let median = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2
    };
    // Inter-reporter dispersion excluding single extreme tails (`sorted[1..n-1]`)
    let inner_lo = if n >= 3 { sorted[1] } else { sorted[0] };
    let inner_hi = if n >= 3 {
        sorted[n - 2]
    } else {
        sorted[n - 1]
    };
    let spread = inner_hi.saturating_sub(inner_lo);
    let conf = 10_000u64.saturating_sub(spread.min(9_500)) as u16;
    (median, conf)
}

fn handle_submit_probability(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let event_id = args.bytes32(0).ok_or(-3)?;
    let prob_bps = args.u64(1).ok_or(-3)?;
    let evidence_hash = args.bytes32(2).ok_or(-3)?;

    if !(PROB_MIN_BPS..=PROB_MAX_BPS).contains(&prob_bps) {
        return Err(ERR_INVALID_PARAMS);
    }

    let mut meta = load_event_meta(&event_id).ok_or(ERR_EVENT_NOT_FOUND)?;
    if meta.status != EVENT_STATUS_ACTIVE {
        return Err(ERR_EVENT_NOT_ACTIVE);
    }

    let rep_n = meta.reporter_count as usize;
    let mut caller_slot: Option<(u8, ReporterSlot)> = None;
    let mut readings = [0u64; MAX_REPORTERS];
    let mut total_bonded = 0u64;

    let mut i = 0usize;
    while i < rep_n {
        let mut sl = load_reporter_slot(&event_id, i as u8).ok_or(ERR_EVENT_NOT_FOUND)?;
        if sl.reporter == caller {
            sl.prob_bps = prob_bps;
            sl.prob_block = context::block_number();
            sl.evidence_hash = evidence_hash;
            caller_slot = Some((i as u8, sl));
        }
        readings[i] = sl.prob_bps;
        total_bonded = total_bonded.saturating_add(load_reporter_acct(&sl.reporter).staked_bond);
        i += 1;
    }

    let (slot_idx, updated_slot) = caller_slot.ok_or(ERR_NOT_PANEL_REPORTER)?;
    store_reporter_slot(&event_id, slot_idx, &updated_slot);

    let (median_prob, conf_bps) = compute_panel_median_and_confidence(&readings, rep_n);
    let current_block = context::block_number();
    let prev_prob = meta.current_prob_bps;

    meta.current_prob_bps = median_prob;
    meta.confidence_bps = conf_bps;
    meta.total_bonded_units = total_bonded;
    meta.prob_seq = meta.prob_seq.saturating_add(1);
    if median_prob != prev_prob || current_block > meta.last_prob_block {
        push_history_point(&event_id, &mut meta, current_block, median_prob);
    }
    if median_prob.abs_diff(prev_prob) >= MATERIAL_SHOCK_DELTA_BPS {
        meta.last_shock_block = current_block;
        meta.last_shock_kind = 1;
        let mut sev = [0u8; 16];
        sev[0..8].copy_from_slice(&current_block.to_be_bytes());
        sev[8..16].copy_from_slice(&median_prob.abs_diff(prev_prob).to_be_bytes());
        events::emit(&[EV_MATERIAL_SHOCK, event_id, addr_topic(&caller)], &sev);
    }
    meta.last_prob_block = current_block;
    store_event_meta(&event_id, &meta);

    let net_ret = implied_net_return_bps(median_prob);
    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&median_prob.to_be_bytes());
    ev[8..16].copy_from_slice(&net_ret.to_be_bytes());
    ev[16..24].copy_from_slice(&meta.prob_seq.to_be_bytes());
    events::emit(&[EV_PROB_UPDATED, event_id, addr_topic(&caller)], &ev);

    ret::write_u64_word(median_prob);
    Ok(())
}

fn handle_report_material_shock(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let event_id = args.bytes32(0).ok_or(-3)?;
    let shock_kind = args.u64(1).ok_or(-3)?.clamp(1, 255) as u8;
    let _evidence_hash = args.bytes32(2).ok_or(-3)?;

    let mut meta = load_event_meta(&event_id).ok_or(ERR_EVENT_NOT_FOUND)?;
    if meta.status != EVENT_STATUS_ACTIVE {
        return Err(ERR_EVENT_NOT_ACTIVE);
    }
    let rep_n = meta.reporter_count as usize;
    let mut is_panel = false;
    let mut i = 0usize;
    while i < rep_n {
        if let Some(sl) = load_reporter_slot(&event_id, i as u8) {
            if sl.reporter == caller {
                is_panel = true;
                break;
            }
        }
        i += 1;
    }
    if !is_panel {
        return Err(ERR_NOT_PANEL_REPORTER);
    }
    let current_block = context::block_number();
    meta.last_shock_block = current_block;
    meta.last_shock_kind = shock_kind;
    store_event_meta(&event_id, &meta);

    let mut sev = [0u8; 16];
    sev[0..8].copy_from_slice(&current_block.to_be_bytes());
    sev[8..16].copy_from_slice(&(shock_kind as u64).to_be_bytes());
    events::emit(&[EV_MATERIAL_SHOCK, event_id, addr_topic(&caller)], &sev);
    ret::write_u64_word(current_block);
    Ok(())
}

fn finalize_event_internal(
    event_id: &[u8; 32],
    meta: &mut EventMeta,
    winning_outcome: u8,
) -> Result<(), i32> {
    let current_block = context::block_number();
    let rep_n = meta.reporter_count as usize;
    let mut slots = [ReporterSlot {
        reporter: [0u8; 20],
        prob_bps: 0,
        prob_block: 0,
        evidence_hash: [0u8; 32],
        vote_outcome: 0,
        proof_hash: [0u8; 32],
    }; MAX_REPORTERS];

    let mut honest_cnt = 0u64;
    let mut i = 0usize;
    while i < rep_n {
        slots[i] = load_reporter_slot(event_id, i as u8).ok_or(ERR_EVENT_NOT_FOUND)?;
        if slots[i].vote_outcome == winning_outcome {
            honest_cnt += 1;
        }
        i += 1;
    }

    // Unlock active locks on all panel reporters, and slash any dissenting rogue voter (`vote != 0 && vote != winning_outcome`)
    let mut slashed_pool = 0u64;
    i = 0;
    while i < rep_n {
        let who = &slots[i].reporter;
        let mut acct = load_reporter_acct(who);
        acct.active_locks = acct.active_locks.saturating_sub(1);
        let v = slots[i].vote_outcome;
        if v != OUTCOME_NONE && v != winning_outcome {
            let penalty = (meta.min_reporter_bond / 2).min(acct.staked_bond);
            acct.staked_bond -= penalty;
            acct.slashed_count = acct.slashed_count.saturating_add(1);
            slashed_pool = slashed_pool.saturating_add(penalty);
        } else if v == winning_outcome {
            acct.honest_resolved = acct.honest_resolved.saturating_add(1);
        }
        store_reporter_acct(who, &acct);
        i += 1;
    }

    // Distribute slashed rogue collateral pro-rata across honest majority voters
    if slashed_pool > 0 && honest_cnt > 0 {
        let per_honest = slashed_pool / honest_cnt;
        let mut rem = slashed_pool - per_honest * honest_cnt;
        i = 0;
        while i < rep_n {
            if slots[i].vote_outcome == winning_outcome {
                let mut acct = load_reporter_acct(&slots[i].reporter);
                let bonus = per_honest + if rem > 0 {
                    rem -= 1;
                    1
                } else {
                    0
                };
                acct.staked_bond = acct.staked_bond.saturating_add(bonus);
                store_reporter_acct(&slots[i].reporter, &acct);
            }
            i += 1;
        }
    }

    meta.status = EVENT_STATUS_FINALIZED;
    meta.final_outcome = winning_outcome;
    meta.tentative_outcome = winning_outcome;
    meta.finalized_block = current_block;
    if winning_outcome == OUTCOME_YES {
        meta.current_prob_bps = PROB_SCALE_BPS;
    } else if winning_outcome == OUTCOME_NO {
        meta.current_prob_bps = 0;
    }
    store_event_meta(event_id, meta);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(winning_outcome as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&honest_cnt.to_be_bytes());
    ev[16..24].copy_from_slice(&slashed_pool.to_be_bytes());
    events::emit(&[EV_EVENT_FINALIZED, *event_id], &ev);
    Ok(())
}

fn handle_submit_outcome_vote(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let event_id = args.bytes32(0).ok_or(-3)?;
    let outcome_u64 = args.u64(1).ok_or(-3)?;
    let proof_hash = args.bytes32(2).ok_or(-3)?;

    if !(1..=3).contains(&outcome_u64) {
        return Err(ERR_INVALID_PARAMS);
    }
    let outcome = outcome_u64 as u8;

    let mut meta = load_event_meta(&event_id).ok_or(ERR_EVENT_NOT_FOUND)?;
    if meta.status == EVENT_STATUS_FINALIZED {
        return Err(ERR_EVENT_NOT_ACTIVE);
    }

    let current_block = context::block_number();
    if current_block < meta.earliest_resolve_block {
        return Err(ERR_TOO_EARLY_TO_RESOLVE);
    }

    let rep_n = meta.reporter_count as usize;
    let mut found_idx: Option<u8> = None;
    let mut counts = [0u8; 4];

    let mut i = 0usize;
    while i < rep_n {
        let mut sl = load_reporter_slot(&event_id, i as u8).ok_or(ERR_EVENT_NOT_FOUND)?;
        if sl.reporter == caller {
            sl.vote_outcome = outcome;
            sl.proof_hash = proof_hash;
            store_reporter_slot(&event_id, i as u8, &sl);
            found_idx = Some(i as u8);
        }
        if (1..=3).contains(&(sl.vote_outcome as usize)) {
            counts[sl.vote_outcome as usize] += 1;
        }
        i += 1;
    }
    if found_idx.is_none() {
        return Err(ERR_NOT_PANEL_REPORTER);
    }

    let mut best_outcome = OUTCOME_NONE;
    let mut best_votes = 0u8;
    let mut o = 1usize;
    while o <= 3 {
        if counts[o] > best_votes {
            best_votes = counts[o];
            best_outcome = o as u8;
        }
        o += 1;
    }

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&(outcome as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&(counts[outcome as usize] as u64).to_be_bytes());
    events::emit(&[EV_OUTCOME_VOTED, event_id, addr_topic(&caller)], &ev);

    if best_votes >= meta.quorum_m {
        // Unanimous N-of-N consensus or 0-block challenge window finalizes immediately!
        if best_votes == meta.reporter_count || meta.challenge_blocks == 0 {
            finalize_event_internal(&event_id, &mut meta, best_outcome)?;
        } else if meta.status != EVENT_STATUS_QUORUM_REACHED
            || meta.tentative_outcome != best_outcome
        {
            meta.status = EVENT_STATUS_QUORUM_REACHED;
            meta.tentative_outcome = best_outcome;
            meta.quorum_block = current_block;
            store_event_meta(&event_id, &meta);
        } else if current_block >= meta.quorum_block.saturating_add(meta.challenge_blocks) {
            finalize_event_internal(&event_id, &mut meta, best_outcome)?;
        }
    }

    ret::write_u64_word(meta.status as u64);
    Ok(())
}

fn handle_finalize_event_outcome(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_NOT_INITIALIZED);
    }
    let event_id = args.bytes32(0).ok_or(-3)?;
    let mut meta = load_event_meta(&event_id).ok_or(ERR_EVENT_NOT_FOUND)?;
    if meta.status == EVENT_STATUS_FINALIZED {
        ret::write_u64_word(meta.final_outcome as u64);
        return Ok(());
    }
    if meta.status != EVENT_STATUS_QUORUM_REACHED || meta.tentative_outcome == OUTCOME_NONE {
        return Err(ERR_EVENT_NOT_ACTIVE);
    }
    let current_block = context::block_number();
    if current_block < meta.quorum_block.saturating_add(meta.challenge_blocks) {
        return Err(ERR_CHALLENGE_WINDOW_OPEN);
    }
    let winning = meta.tentative_outcome;
    finalize_event_internal(&event_id, &mut meta, winning)?;
    ret::write_u64_word(winning as u64);
    Ok(())
}

fn handle_get_event_verification(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let meta = load_event_meta(&event_id);
    let mut out = [0u8; VERIFICATION_BYTES];
    encode_verification_bytes(meta.as_ref(), &mut out);
    ret::write_abi_bytes(&out);
    Ok(())
}

fn handle_get_event_shock_block(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let shock_blk = load_event_meta(&event_id)
        .map(|m| m.last_shock_block)
        .unwrap_or(0);
    ret::write_u64_word(shock_blk);
    Ok(())
}

fn handle_get_event_details(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let Some(meta) = load_event_meta(&event_id) else {
        ret::write_abi_bytes(&[]);
        return Ok(());
    };

    let mut str_buf = [0u8; 6 + MAX_TITLE_LEN + MAX_CATEGORY_LEN + MAX_SOURCE_LEN];
    let str_n = storage::get_into(event_strings_key(&event_id).as_slice(), &mut str_buf)
        .unwrap_or(6)
        .max(6);

    let mut hist_pts = [(0u64, 0u64); HISTORY_RING_CAP];
    let hist_cnt = read_ordered_history(&event_id, meta.history_total, &mut hist_pts);

    unsafe {
        let out = &mut *core::ptr::addr_of_mut!(VIEW_BUF);
        let mut ver = [0u8; VERIFICATION_BYTES];
        encode_verification_bytes(Some(&meta), &mut ver);
        out[0..VERIFICATION_BYTES].copy_from_slice(&ver);
        let mut pos = VERIFICATION_BYTES;

        out[pos..pos + 20].copy_from_slice(&meta.creator);
        pos += 20;
        out[pos..pos + 2].copy_from_slice(&(hist_cnt as u16).to_be_bytes());
        pos += 2;
        out[pos..pos + str_n].copy_from_slice(&str_buf[..str_n]);
        pos += str_n;

        let rep_n = meta.reporter_count as usize;
        let mut i = 0usize;
        while i < rep_n {
            let mut slot_raw = [0u8; REPORTER_SLOT_BYTES];
            let _ = storage::get_into(event_slot_key(&event_id, i as u8).as_slice(), &mut slot_raw);
            out[pos..pos + REPORTER_SLOT_BYTES].copy_from_slice(&slot_raw);
            pos += REPORTER_SLOT_BYTES;
            i += 1;
        }

        i = 0;
        while i < hist_cnt {
            out[pos..pos + 8].copy_from_slice(&hist_pts[i].0.to_be_bytes());
            out[pos + 8..pos + 16].copy_from_slice(&hist_pts[i].1.to_be_bytes());
            pos += 16;
            i += 1;
        }

        ret::write_abi_bytes(&out[..pos]);
    }
    Ok(())
}

fn handle_get_events_slice(args: &CalldataReader) -> Result<(), i32> {
    let offset = args.u64(0).unwrap_or(0);
    let limit = args.u64(1).unwrap_or(16).min(MAX_SLICE_LIMIT);
    let total = storage::get_u64(KEY_EVENT_COUNT);

    unsafe {
        let out = &mut *core::ptr::addr_of_mut!(VIEW_BUF);
        out[0..8].copy_from_slice(&total.to_be_bytes());
        let mut pos = 16usize;
        let mut returned = 0u64;
        let mut idx = offset;

        while idx < total && returned < limit && pos + 320 < out.len() {
            let mut eid = [0u8; 32];
            if storage::get_into(event_idx_key(idx).as_slice(), &mut eid) == Some(32) {
                if let Some(meta) = load_event_meta(&eid) {
                    out[pos..pos + 32].copy_from_slice(&eid);
                    pos += 32;
                    let mut ver = [0u8; VERIFICATION_BYTES];
                    encode_verification_bytes(Some(&meta), &mut ver);
                    out[pos..pos + VERIFICATION_BYTES].copy_from_slice(&ver);
                    pos += VERIFICATION_BYTES;

                    let mut str_buf =
                        [0u8; 6 + MAX_TITLE_LEN + MAX_CATEGORY_LEN + MAX_SOURCE_LEN];
                    let sn = storage::get_into(event_strings_key(&eid).as_slice(), &mut str_buf)
                        .unwrap_or(6);
                    if sn >= 6 {
                        let t_len =
                            u16::from_be_bytes([str_buf[0], str_buf[1]]) as usize;
                        let c_len =
                            u16::from_be_bytes([str_buf[2], str_buf[3]]) as usize;
                        let safe_t = t_len.min(MAX_TITLE_LEN).min(sn.saturating_sub(6));
                        let safe_c = c_len
                            .min(MAX_CATEGORY_LEN)
                            .min(sn.saturating_sub(6 + safe_t));
                        out[pos..pos + 2].copy_from_slice(&(safe_t as u16).to_be_bytes());
                        out[pos + 2..pos + 4].copy_from_slice(&(safe_c as u16).to_be_bytes());
                        pos += 4;
                        out[pos..pos + safe_t].copy_from_slice(&str_buf[6..6 + safe_t]);
                        pos += safe_t;
                        out[pos..pos + safe_c]
                            .copy_from_slice(&str_buf[6 + safe_t..6 + safe_t + safe_c]);
                        pos += safe_c;
                    } else {
                        out[pos..pos + 4].copy_from_slice(&[0, 0, 0, 0]);
                        pos += 4;
                    }
                    returned += 1;
                }
            }
            idx += 1;
        }
        out[8..16].copy_from_slice(&returned.to_be_bytes());
        ret::write_abi_bytes(&out[..pos]);
    }
    Ok(())
}

fn handle_event_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_EVENT_COUNT));
    Ok(())
}

fn handle_total_staked_bonds(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_TOTAL_STAKED));
    Ok(())
}

fn handle_identity_registry(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_REGISTRY).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_bond_ledger(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_BOND_LEDGER).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_bond_escrow_identity(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_BOND_ESCROW).unwrap_or([0u8; 20]));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::mock;

    const REG_ADDR: [u8; 20] = [0x11; 20];
    const BOND_LEDGER: [u8; 20] = [0x22; 20];
    const ESCROW_ID: [u8; 20] = [0x33; 20];
    const ORACLE_ADDR: [u8; 20] = [0x44; 20];

    const REP_1: [u8; 20] = [0x51; 20];
    const REP_2: [u8; 20] = [0x52; 20];
    const REP_3: [u8; 20] = [0x53; 20];
    const OUTSIDER: [u8; 20] = [0x99; 20];

    fn mock_registry(cd: &[u8]) -> i32 {
        if cd.len() >= 36 && cd[0..4] == selector("isValidIdentity(address)") {
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&cd[16..36]);
            let valid = matches!(addr, ESCROW_ID | REP_1 | REP_2 | REP_3 | OUTSIDER);
            ret::write_bool(valid);
            return 32;
        }
        -1
    }

    fn mock_ledger(cd: &[u8]) -> i32 {
        if cd.len() >= 100 && cd[0..4] == selector("dexTransfer(address,address,uint64)") {
            let mut from = [0u8; 20];
            let mut to = [0u8; 20];
            from.copy_from_slice(&cd[16..36]);
            to.copy_from_slice(&cd[48..68]);
            let mut ab = [0u8; 8];
            ab.copy_from_slice(&cd[92..100]);
            let amt = u64::from_be_bytes(ab);
            let fk = KeyBuilder::<32>::new().push(b"bal:").push(&from);
            let tk = KeyBuilder::<32>::new().push(b"bal:").push(&to);
            let fb = storage::get_u64(fk.as_slice());
            if fb < amt {
                return -20;
            }
            storage::set_u64(fk.as_slice(), fb - amt);
            storage::set_u64(tk.as_slice(), storage::get_u64(tk.as_slice()) + amt);
            ret::write_bool(true);
            return 32;
        }
        if cd.len() >= 36 && cd[0..4] == selector("balanceOf(address)") {
            let mut who = [0u8; 20];
            who.copy_from_slice(&cd[16..36]);
            let k = KeyBuilder::<32>::new().push(b"bal:").push(&who);
            ret::write_u64_word(storage::get_u64(k.as_slice()));
            return 32;
        }
        if cd.len() >= 68 && cd[0..4] == selector("mint(address,uint64)") {
            let mut who = [0u8; 20];
            who.copy_from_slice(&cd[16..36]);
            let mut ab = [0u8; 8];
            ab.copy_from_slice(&cd[60..68]);
            let amt = u64::from_be_bytes(ab);
            let k = KeyBuilder::<32>::new().push(b"bal:").push(&who);
            storage::set_u64(k.as_slice(), storage::get_u64(k.as_slice()) + amt);
            ret::write_bool(true);
            return 32;
        }
        -1
    }

    fn mint(who: [u8; 20], amt: u64) {
        let cd = CallEncoder::<96>::new(selector("mint(address,uint64)"))
            .push_address(&who)
            .push_u64(amt);
        mock::transact_as(who, BOND_LEDGER, cd.as_slice()).unwrap();
    }

    fn build_register_calldata(
        event_id: [u8; 32],
        earliest_blk: u64,
        init_prob_bps: u64,
        quorum_m: u64,
        min_bond: u64,
        challenge_blks: u64,
        reps: &[[u8; 20]],
    ) -> Vec<u8> {
        let title = b"MAS 25bps Policy Easing Decision";
        let cat = b"MACRO";
        let src = b"https://www.mas.gov.sg/monetary-policy";
        let mut packed_reps = Vec::with_capacity(reps.len() * 20);
        for r in reps {
            packed_reps.extend_from_slice(r);
        }

        // 10 head words = 320 bytes
        let mut enc = CallEncoder::<1024>::new(selector(
            "registerEvent(bytes32,string,string,string,uint64,uint64,uint64,uint64,uint64,bytes)",
        ));
        let off_title = 320u64;
        let off_cat = off_title + 32 + ((title.len() as u64 + 31) / 32) * 32;
        let off_src = off_cat + 32 + ((cat.len() as u64 + 31) / 32) * 32;
        let off_reps = off_src + 32 + ((src.len() as u64 + 31) / 32) * 32;

        enc = enc
            .push_bytes32(&event_id)
            .push_u64(off_title)
            .push_u64(off_cat)
            .push_u64(off_src)
            .push_u64(earliest_blk)
            .push_u64(init_prob_bps)
            .push_u64(quorum_m)
            .push_u64(min_bond)
            .push_u64(challenge_blks)
            .push_u64(off_reps)
            .push_dynamic_bytes_tail(title)
            .push_dynamic_bytes_tail(cat)
            .push_dynamic_bytes_tail(src)
            .push_dynamic_bytes_tail(&packed_reps);
        enc.as_slice().to_vec()
    }

    #[test]
    fn test_bft_median_probability_quorum_resolution_and_rogue_slashing() {
        mock::reset();
        mock::set_self_address(ORACLE_ADDR);
        mock::register_hps(REG_ADDR, mock_registry);
        mock::register_hps(BOND_LEDGER, mock_ledger);
        mock::register_hps(ORACLE_ADDR, dispatch_calldata);

        mint(ESCROW_ID, 50_000_000);
        mint(REP_1, 3_000_000);
        mint(REP_2, 3_000_000);
        mint(REP_3, 3_000_000);

        mock::set_block_number(10);
        let init_cd = CallEncoder::<128>::new(selector("initialize(address,address,address)"))
            .push_address(&REG_ADDR)
            .push_address(&BOND_LEDGER)
            .push_address(&ESCROW_ID);
        mock::transact_as(ESCROW_ID, ORACLE_ADDR, init_cd.as_slice()).unwrap();

        // Stake $200.00 (2_000_000 units) per reporter
        for r in [REP_1, REP_2, REP_3] {
            let st_cd =
                CallEncoder::<64>::new(selector("stakeReporterBond(uint64)")).push_u64(2_000_000);
            mock::transact_as(r, ORACLE_ADDR, st_cd.as_slice()).unwrap();
        }

        let ev_id = keccak256(b"EVENT_MAS_RATE_CUT_Q4");

        // Reject insecure 1-of-3 non-majority quorum!
        let bad_cd =
            build_register_calldata(ev_id, 25, 4_000, 1, 2_000_000, 2, &[REP_1, REP_2, REP_3]);
        assert_eq!(
            mock::transact_as(REP_1, ORACLE_ADDR, &bad_cd),
            Err(ERR_INSECURE_PANEL)
        );

        // Register valid 2-of-3 bonded panel at 40.00% initial probability (1.50x net return / $1)
        let ok_cd =
            build_register_calldata(ev_id, 25, 4_000, 2, 2_000_000, 2, &[REP_1, REP_2, REP_3]);
        mock::transact_as(REP_1, ORACLE_ADDR, &ok_cd).unwrap();

        // Bond withdrawal MUST fail while event is active (`ERR_BOND_LOCKED`)
        let wd_cd =
            CallEncoder::<64>::new(selector("withdrawReporterBond(uint64)")).push_u64(500_000);
        assert_eq!(
            mock::transact_as(REP_1, ORACLE_ADDR, wd_cd.as_slice()),
            Err(ERR_BOND_LOCKED)
        );

        // Block 12: Rogue REP_3 tries to spike probability to 99.00% (9900 bps)!
        // Median of [4000, 4000, 9900] MUST remain 4000!
        mock::set_block_number(12);
        let spike_cd = CallEncoder::<128>::new(selector("submitProbability(bytes32,uint64,bytes32)"))
            .push_bytes32(&ev_id)
            .push_u64(9_900)
            .push_bytes32(&[0xAA; 32]);
        let r_spike = mock::transact_as(REP_3, ORACLE_ADDR, spike_cd.as_slice()).unwrap();
        assert_eq!(
            u64::from_be_bytes(r_spike[24..32].try_into().unwrap()),
            4_000
        );

        // Block 14: Honest REP_1 updates to 48.00% (4800 bps) -> Median of [4800, 4000, 9900] moves cleanly to 4800!
        mock::set_block_number(14);
        let p1_cd = CallEncoder::<128>::new(selector("submitProbability(bytes32,uint64,bytes32)"))
            .push_bytes32(&ev_id)
            .push_u64(4_800)
            .push_bytes32(&[0xBB; 32]);
        let r_p1 = mock::transact_as(REP_1, ORACLE_ADDR, p1_cd.as_slice()).unwrap();
        assert_eq!(
            u64::from_be_bytes(r_p1[24..32].try_into().unwrap()),
            4_800
        );

        // Cannot vote outcome before `earliest_resolve_block = 25`
        let early_vote =
            CallEncoder::<128>::new(selector("submitOutcomeVote(bytes32,uint64,bytes32)"))
                .push_bytes32(&ev_id)
                .push_u64(OUTCOME_YES as u64)
                .push_bytes32(&[0x01; 32]);
        assert_eq!(
            mock::transact_as(REP_1, ORACLE_ADDR, early_vote.as_slice()),
            Err(ERR_TOO_EARLY_TO_RESOLVE)
        );

        // Block 26: Rogue REP_3 votes NO (2), while honest REP_1 & REP_2 vote YES (1) -> 2-of-3 quorum reached!
        mock::set_block_number(26);
        let rogue_vote =
            CallEncoder::<128>::new(selector("submitOutcomeVote(bytes32,uint64,bytes32)"))
                .push_bytes32(&ev_id)
                .push_u64(OUTCOME_NO as u64)
                .push_bytes32(&[0xEE; 32]);
        mock::transact_as(REP_3, ORACLE_ADDR, rogue_vote.as_slice()).unwrap();
        mock::transact_as(REP_1, ORACLE_ADDR, early_vote.as_slice()).unwrap();
        mock::transact_as(REP_2, ORACLE_ADDR, early_vote.as_slice()).unwrap();

        // Challenge window is 2 blocks (26 + 2 = 28), so finalizing at block 27 MUST wait!
        mock::set_block_number(27);
        let fin_cd = CallEncoder::<64>::new(selector("finalizeEventOutcome(bytes32)"))
            .push_bytes32(&ev_id);
        assert_eq!(
            mock::transact_as(OUTSIDER, ORACLE_ADDR, fin_cd.as_slice()),
            Err(ERR_CHALLENGE_WINDOW_OPEN)
        );

        // Block 28: Finalizes cleanly to OUTCOME_YES, slashes REP_3 by 1_000_000, and rewards REP_1 & REP_2 +500_000 each!
        mock::set_block_number(28);
        let fin_res = mock::transact_as(OUTSIDER, ORACLE_ADDR, fin_cd.as_slice()).unwrap();
        assert_eq!(fin_res[31], OUTCOME_YES);

        let a1 = load_reporter_acct(&REP_1);
        let a2 = load_reporter_acct(&REP_2);
        let a3 = load_reporter_acct(&REP_3);
        assert_eq!(a3.staked_bond, 1_000_000);
        assert_eq!(a3.slashed_count, 1);
        assert_eq!(a1.staked_bond, 2_500_000);
        assert_eq!(a2.staked_bond, 2_500_000);
        assert_eq!(a1.active_locks, 0);
    }
}
