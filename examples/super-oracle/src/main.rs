//! # `super-oracle` (`super_oracle.wasm`) — Unified Multi-Domain Bonded BFT SuperOracle HFS
//!
//! Single canonical Truth-Attestation & Staking Halt-Free Subroutine serving all SuperLexicon
//! verticals (`WeatherShield`, `Lexi World Cup`, `DEX CLOB` FX/Assets, `Accounting` IFRS FX,
//! Supply-Chain/IoT Attestations) while keeping domain pricing logic inside consumer HFS contracts:
//!
//! 1. **Unified Staked Reporter Pool**: Reporters stake PUSD once (`claimAndStakeDemoBond`,
//!    `syncDepositedBond`, `stakeBond`, `withdrawBond`), earning cumulative reputation across all
//!    feeds they serve.
//! 2. **Three Universal Feed Schemas**:
//!    - `1 = SCALAR_I64_STREAM`: Sorted BFT median (`i64 x100`), MAD spread, packed covariates,
//!      and 32-step chronological history ring buffer.
//!    - `2 = DISCRETE_OUTCOME`: $M$-of-$N$ supermajority agreement on `(outcome_code, score_a, score_b)`.
//!    - `3 = BYTES32_DIGEST`: $M$-of-$N$ supermajority agreement on `bytes32` Merkle/payload roots.
//! 3. **Challenge Window & Automatic 50% Outlier Bond Slashing (`finalizeFeed`)**:
//!    - Slashes 50% of staked bond from reporters deviating beyond `max_deviation_x100` (scalars)
//!      or contradicting the finalized supermajority outcome/digest.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::require_valid_identity;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const SCHEMA_SCALAR_I64_STREAM: u8 = 1;
pub const SCHEMA_DISCRETE_OUTCOME: u8 = 2;
pub const SCHEMA_BYTES32_DIGEST: u8 = 3;

pub const FEED_STATUS_NONE: u8 = 0;
pub const FEED_STATUS_ACTIVE: u8 = 1;
pub const FEED_STATUS_QUORUM_REACHED: u8 = 2;
pub const FEED_STATUS_FINALIZED: u8 = 3;

pub const MAX_REPORTERS_PER_FEED: usize = 9;
pub const HISTORY_RING_CAP: usize = 32;
pub const DEFAULT_MIN_BOND: u64 = 1_000_000; // $100.00 PUSD (4 decimals)
pub const DEMO_BOND_GRANT: u64 = 5_000_000; // $500.00 PUSD

pub const ERR_NOT_INITIALIZED: i32 = -10;
pub const ERR_ALREADY_INITIALIZED: i32 = -11;
pub const ERR_NOT_ADMIN: i32 = -12;
pub const ERR_INVALID_PARAMS: i32 = -31;
pub const ERR_FEED_NOT_FOUND: i32 = -33;
pub const ERR_INSUFFICIENT_BOND: i32 = -35;
pub const ERR_FEED_FULL: i32 = -37;
pub const ERR_FEED_NOT_ACTIVE: i32 = -38;
pub const ERR_TOO_EARLY: i32 = -39;
pub const ERR_CHALLENGE_OPEN: i32 = -40;
pub const ERR_QUORUM_NOT_MET: i32 = -41;
pub const ERR_SCHEMA_MISMATCH: i32 = -42;
pub const ERR_FAUCET_DEPLETED: i32 = -46;

const FEED_META_BYTES: usize = 160;
const SLOT_BYTES: usize = 112;
const REP_ACCT_BYTES: usize = 32;
const HIST_BYTES: usize = 32;

#[cfg(target_arch = "wasm32")]
static mut VIEW_BUF: [u8; 32_768] = [0u8; 32_768];

#[inline]
fn with_view_buf<R>(f: impl FnOnce(&mut [u8; 32_768]) -> R) -> R {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        f(&mut *core::ptr::addr_of_mut!(VIEW_BUF))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut buf = Box::new([0u8; 32_768]);
        f(&mut buf)
    }
}

const KEY_INIT: &[u8] = b"so:init";
const KEY_ADMIN: &[u8] = b"so:admin";
const KEY_ID_REG: &[u8] = b"so:idreg";
const KEY_ORA_REG: &[u8] = b"so:orareg";
const KEY_BOND_LEDGER: &[u8] = b"so:bled";
const KEY_BOND_ESCROW: &[u8] = b"so:besc";
const KEY_TOTAL_ACCOUNTED: &[u8] = b"so:tot_acc";
const KEY_SLASHED_POOL: &[u8] = b"so:slashed";

const EV_INIT: [u8; 32] = event_topic("SuperOracleInitialized(address,address,address)");
const EV_BOND_UPDATED: [u8; 32] = event_topic("SuperOracleBondUpdated(address,uint64,uint64)");
const EV_SCALAR_REPORTED: [u8; 32] =
    event_topic("SuperOracleScalarReported(bytes32,address,uint64,uint64)");
const EV_OUTCOME_REPORTED: [u8; 32] =
    event_topic("SuperOracleOutcomeReported(bytes32,address,uint64,uint64)");
const EV_DIGEST_REPORTED: [u8; 32] =
    event_topic("SuperOracleDigestReported(bytes32,address,bytes32)");
const EV_FINALIZED: [u8; 32] = event_topic("SuperOracleFeedFinalized(bytes32,uint64,bytes32)");

hps_entry! {
    "initialize(address,address,address,address)"                                  => handle_initialize,
    "setOracleRegistry(address)"                                                   => handle_set_oracle_registry,
    "oracleRegistry()"                                                             => handle_get_oracle_registry,
    "bondLedger()"                                                                 => handle_get_bond_ledger,
    "bondEscrow()"                                                                 => handle_get_bond_escrow,
    "claimAndStakeDemoBond()"                                                      => handle_claim_demo_bond,
    "syncDepositedBond()"                                                          => handle_sync_deposited_bond,
    "stakeBond(uint64)"                                                            => handle_stake_bond,
    "withdrawBond(uint64)"                                                         => handle_withdraw_bond,
    "getReporterStake(address)"                                                    => handle_get_reporter_stake,
    "ensureFeedInitialized(bytes32,uint64,uint64,uint64,uint64,uint64)"            => handle_ensure_feed_init,
    "submitScalarStream(bytes32,uint64,uint64,bytes32)"                            => handle_submit_scalar_stream,
    "submitFinalScalar(bytes32,uint64,bytes32)"                                    => handle_submit_final_scalar,
    "submitDiscreteOutcome(bytes32,uint64,uint64,uint64,bytes32)"                  => handle_submit_discrete_outcome,
    "submitDigestAttestation(bytes32,bytes32,bytes32)"                             => handle_submit_digest_attestation,
    "finalizeFeed(bytes32)"                                                        => handle_finalize_feed,
    "getReporterCursor(bytes32,address)"                                           => handle_get_reporter_cursor,
    "getFeedState(bytes32)"                                                        => handle_get_feed_state,
    "getFeedDetails(bytes32)"                                                      => handle_get_feed_details,
}

#[derive(Clone, Copy, Default)]
struct ReporterAcct {
    staked_bond: u64,
    reports_count: u64,
    slashes_count: u64,
    last_active_block: u64,
}

#[derive(Clone, Copy)]
struct FeedMeta {
    status: u8,
    schema_kind: u8,
    connector_kind: u8,
    quorum_m: u8,
    slot_count: u8,
    active_count: u8,
    seq: u64,
    expiry_block: u64,
    min_bond: u64,
    challenge_blocks: u64,
    quorum_block: u64,
    finalized_block: u64,
    max_deviation_x100: u64,
    median_scalar_x100: i64,
    spread_x100: u64,
    bft_covariates: u64,
    consensus_outcome: u16,
    consensus_score_a: i32,
    consensus_score_b: i32,
    consensus_digest: [u8; 32],
    history_total: u64,
}

#[derive(Clone, Copy)]
struct FeedSlot {
    reporter: [u8; 20],
    has_live: u8,
    has_final: u8,
    slashed: u8,
    outcome_code: u16,
    score_a: i32,
    score_b: i32,
    scalar_x100: i64,
    final_scalar_x100: i64,
    covariates: u64,
    last_block: u64,
    attested_root: [u8; 32],
    raw_digest: [u8; 32],
}

#[inline]
fn addr_topic(a: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(a);
    t
}

#[inline]
fn read_u64(b: &[u8], off: usize) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&b[off..off + 8]);
    u64::from_be_bytes(arr)
}
#[inline]
fn read_i64(b: &[u8], off: usize) -> i64 {
    read_u64(b, off) as i64
}
#[inline]
fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
#[inline]
fn read_i32(b: &[u8], off: usize) -> i32 {
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&b[off..off + 4]);
    i32::from_be_bytes(arr)
}

fn rep_acct_key(rep: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"so:ra:").push(rep)
}
fn demo_claim_key(rep: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"so:dc:").push(rep)
}
fn feed_meta_key(fid: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"so:fm:").push(fid)
}
fn feed_slot_key(fid: &[u8; 32], idx: u8) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"so:fs:").push(fid).push(&[idx])
}
fn feed_hist_key(fid: &[u8; 32], pos: u8) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"so:fh:").push(fid).push(&[pos])
}

fn load_rep_acct(rep: &[u8; 20]) -> ReporterAcct {
    let mut b = [0u8; REP_ACCT_BYTES];
    if storage::get_into(rep_acct_key(rep).as_slice(), &mut b) != Some(REP_ACCT_BYTES) {
        return ReporterAcct::default();
    }
    ReporterAcct {
        staked_bond: read_u64(&b, 0),
        reports_count: read_u64(&b, 8),
        slashes_count: read_u64(&b, 16),
        last_active_block: read_u64(&b, 24),
    }
}

fn save_rep_acct(rep: &[u8; 20], a: &ReporterAcct) {
    let mut b = [0u8; REP_ACCT_BYTES];
    b[0..8].copy_from_slice(&a.staked_bond.to_be_bytes());
    b[8..16].copy_from_slice(&a.reports_count.to_be_bytes());
    b[16..24].copy_from_slice(&a.slashes_count.to_be_bytes());
    b[24..32].copy_from_slice(&a.last_active_block.to_be_bytes());
    storage::set(rep_acct_key(rep).as_slice(), &b);
}

fn save_feed_meta(fid: &[u8; 32], m: &FeedMeta) {
    let mut b = [0u8; FEED_META_BYTES];
    b[0] = m.status;
    b[1] = m.schema_kind;
    b[2] = m.connector_kind;
    b[3] = m.quorum_m;
    b[4] = m.slot_count;
    b[5] = m.active_count;
    b[6..8].copy_from_slice(&m.consensus_outcome.to_be_bytes());
    b[8..16].copy_from_slice(&m.seq.to_be_bytes());
    b[16..24].copy_from_slice(&m.expiry_block.to_be_bytes());
    b[24..32].copy_from_slice(&m.min_bond.to_be_bytes());
    b[32..40].copy_from_slice(&m.challenge_blocks.to_be_bytes());
    b[40..48].copy_from_slice(&m.quorum_block.to_be_bytes());
    b[48..56].copy_from_slice(&m.finalized_block.to_be_bytes());
    b[56..64].copy_from_slice(&m.max_deviation_x100.to_be_bytes());
    b[64..72].copy_from_slice(&(m.median_scalar_x100 as u64).to_be_bytes());
    b[72..80].copy_from_slice(&m.spread_x100.to_be_bytes());
    b[80..88].copy_from_slice(&m.bft_covariates.to_be_bytes());
    b[88..92].copy_from_slice(&m.consensus_score_a.to_be_bytes());
    b[92..96].copy_from_slice(&m.consensus_score_b.to_be_bytes());
    b[96..128].copy_from_slice(&m.consensus_digest);
    b[128..136].copy_from_slice(&m.history_total.to_be_bytes());
    storage::set(feed_meta_key(fid).as_slice(), &b);
}

fn load_feed_meta(fid: &[u8; 32]) -> Option<FeedMeta> {
    let mut b = [0u8; FEED_META_BYTES];
    if storage::get_into(feed_meta_key(fid).as_slice(), &mut b) != Some(FEED_META_BYTES) {
        return None;
    }
    let mut consensus_digest = [0u8; 32];
    consensus_digest.copy_from_slice(&b[96..128]);
    Some(FeedMeta {
        status: b[0],
        schema_kind: b[1],
        connector_kind: b[2],
        quorum_m: b[3],
        slot_count: b[4],
        active_count: b[5],
        consensus_outcome: read_u16(&b, 6),
        seq: read_u64(&b, 8),
        expiry_block: read_u64(&b, 16),
        min_bond: read_u64(&b, 24),
        challenge_blocks: read_u64(&b, 32),
        quorum_block: read_u64(&b, 40),
        finalized_block: read_u64(&b, 48),
        max_deviation_x100: read_u64(&b, 56),
        median_scalar_x100: read_i64(&b, 64),
        spread_x100: read_u64(&b, 72),
        bft_covariates: read_u64(&b, 80),
        consensus_score_a: read_i32(&b, 88),
        consensus_score_b: read_i32(&b, 92),
        consensus_digest,
        history_total: read_u64(&b, 128),
    })
}

fn save_slot(fid: &[u8; 32], idx: u8, s: &FeedSlot) {
    let mut b = [0u8; SLOT_BYTES];
    b[0..20].copy_from_slice(&s.reporter);
    b[20] = s.has_live;
    b[21] = s.has_final;
    b[22] = s.slashed;
    b[24..26].copy_from_slice(&s.outcome_code.to_be_bytes());
    b[26..30].copy_from_slice(&s.score_a.to_be_bytes());
    b[30..34].copy_from_slice(&s.score_b.to_be_bytes());
    b[34..42].copy_from_slice(&(s.scalar_x100 as u64).to_be_bytes());
    b[42..50].copy_from_slice(&(s.final_scalar_x100 as u64).to_be_bytes());
    b[50..58].copy_from_slice(&s.covariates.to_be_bytes());
    b[58..66].copy_from_slice(&s.last_block.to_be_bytes());
    b[66..80].copy_from_slice(&s.attested_root[0..14]);
    // Store full 32B attested_root in secondary key if digest schema, and full raw_digest in b[80..112]
    b[80..112].copy_from_slice(&s.raw_digest);
    storage::set(feed_slot_key(fid, idx).as_slice(), &b);
    let rk = KeyBuilder::<48>::new().push(b"so:fr:").push(fid).push(&[idx]);
    storage::set(rk.as_slice(), &s.attested_root);
}

fn load_slot(fid: &[u8; 32], idx: u8) -> Option<FeedSlot> {
    let mut b = [0u8; SLOT_BYTES];
    if storage::get_into(feed_slot_key(fid, idx).as_slice(), &mut b) != Some(SLOT_BYTES) {
        return None;
    }
    let mut reporter = [0u8; 20];
    reporter.copy_from_slice(&b[0..20]);
    let mut raw_digest = [0u8; 32];
    raw_digest.copy_from_slice(&b[80..112]);
    let mut attested_root = [0u8; 32];
    let rk = KeyBuilder::<48>::new().push(b"so:fr:").push(fid).push(&[idx]);
    let _ = storage::get_into(rk.as_slice(), &mut attested_root);
    Some(FeedSlot {
        reporter,
        has_live: b[20],
        has_final: b[21],
        slashed: b[22],
        outcome_code: read_u16(&b, 24),
        score_a: read_i32(&b, 26),
        score_b: read_i32(&b, 30),
        scalar_x100: read_i64(&b, 34),
        final_scalar_x100: read_i64(&b, 42),
        covariates: read_u64(&b, 50),
        last_block: read_u64(&b, 58),
        attested_root,
        raw_digest,
    })
}

fn find_or_allocate_slot(fid: &[u8; 32], meta: &mut FeedMeta, reporter: &[u8; 20]) -> Result<(u8, FeedSlot), i32> {
    for i in 0..meta.slot_count {
        if let Some(s) = load_slot(fid, i) {
            if &s.reporter == reporter {
                return Ok((i, s));
            }
        }
    }
    if (meta.slot_count as usize) >= MAX_REPORTERS_PER_FEED {
        return Err(ERR_FEED_FULL);
    }
    let idx = meta.slot_count;
    meta.slot_count += 1;
    let slot = FeedSlot {
        reporter: *reporter,
        has_live: 0,
        has_final: 0,
        slashed: 0,
        outcome_code: 0,
        score_a: 0,
        score_b: 0,
        scalar_x100: 0,
        final_scalar_x100: 0,
        covariates: 0,
        last_block: 0,
        attested_root: [0u8; 32],
        raw_digest: [0u8; 32],
    };
    save_slot(fid, idx, &slot);
    Ok((idx, slot))
}

pub fn median_and_mad_i64(vals: &mut [i64]) -> (i64, u64) {
    let n = vals.len();
    if n == 0 {
        return (0, 0);
    }
    for i in 1..n {
        let mut j = i;
        while j > 0 && vals[j - 1] > vals[j] {
            vals.swap(j - 1, j);
            j -= 1;
        }
    }
    let med = if n % 2 == 1 {
        vals[n / 2]
    } else {
        ((vals[n / 2 - 1] as i128 + vals[n / 2] as i128) / 2) as i64
    };
    let mut devs = [0i64; MAX_REPORTERS_PER_FEED];
    for (idx, &v) in vals.iter().enumerate() {
        devs[idx] = (v as i128 - med as i128).unsigned_abs().min(i64::MAX as u128) as i64;
    }
    let dslice = &mut devs[..n];
    for i in 1..n {
        let mut j = i;
        while j > 0 && dslice[j - 1] > dslice[j] {
            dslice.swap(j - 1, j);
            j -= 1;
        }
    }
    let mad = dslice[n / 2].max(0) as u64;
    (med, mad)
}

fn append_scalar_history(fid: &[u8; 32], m: &mut FeedMeta, blk: u64, med: i64, spread: u64, cov: u64) {
    let pos = (m.history_total % (HISTORY_RING_CAP as u64)) as u8;
    let mut b = [0u8; HIST_BYTES];
    b[0..8].copy_from_slice(&blk.to_be_bytes());
    b[8..16].copy_from_slice(&(med as u64).to_be_bytes());
    b[16..24].copy_from_slice(&spread.to_be_bytes());
    b[24..32].copy_from_slice(&cov.to_be_bytes());
    storage::set(feed_hist_key(fid, pos).as_slice(), &b);
    m.history_total = m.history_total.saturating_add(1);
}

fn call_balance_of(ledger: &[u8; 20], holder: &[u8; 20]) -> u64 {
    let cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") }).push_address(holder);
    call::static_call_u64(ledger, cd.as_slice()).unwrap_or(0)
}

fn ensure_valid_caller() -> Result<[u8; 20], i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_NOT_INITIALIZED);
    }
    let id_reg = storage::get_address(KEY_ID_REG).ok_or(ERR_NOT_INITIALIZED)?;
    let caller = context::msg_sender();
    require_valid_identity(&id_reg, &caller)?;
    Ok(caller)
}

fn require_bonded_reporter(min_bond: u64) -> Result<([u8; 20], ReporterAcct), i32> {
    let caller = ensure_valid_caller()?;
    let acct = load_rep_acct(&caller);
    if acct.staked_bond < min_bond {
        return Err(ERR_INSUFFICIENT_BOND);
    }
    Ok((caller, acct))
}

fn slash_reporter_half_bond(rep: &[u8; 20]) {
    let mut acct = load_rep_acct(rep);
    let penalty = acct.staked_bond / 2;
    if penalty > 0 {
        acct.staked_bond = acct.staked_bond.saturating_sub(penalty);
        acct.slashes_count = acct.slashes_count.saturating_add(1);
        save_rep_acct(rep, &acct);
        storage::set_u64(
            KEY_SLASHED_POOL,
            storage::get_u64(KEY_SLASHED_POOL).saturating_add(penalty),
        );
    }
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(ERR_ALREADY_INITIALIZED);
    }
    let id_reg = args.address(0).ok_or(-3)?;
    let ora_reg = args.address(1).ok_or(-3)?;
    let bond_ledger = args.address(2).ok_or(-3)?;
    let bond_escrow = args.address(3).ok_or(-3)?;
    if id_reg == [0u8; 20] || bond_ledger == [0u8; 20] || bond_escrow == [0u8; 20] {
        return Err(ERR_INVALID_PARAMS);
    }
    require_valid_identity(&id_reg, &bond_escrow)?;

    storage::set_address(KEY_ADMIN, &context::msg_sender());
    storage::set_address(KEY_ID_REG, &id_reg);
    storage::set_address(KEY_ORA_REG, &ora_reg);
    storage::set_address(KEY_BOND_LEDGER, &bond_ledger);
    storage::set_address(KEY_BOND_ESCROW, &bond_escrow);
    storage::set_u64(KEY_INIT, 1);

    events::emit(
        &[
            EV_INIT,
            addr_topic(&id_reg),
            addr_topic(&bond_ledger),
            addr_topic(&bond_escrow),
        ],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_set_oracle_registry(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_NOT_INITIALIZED);
    }
    let admin = storage::get_address(KEY_ADMIN).ok_or(ERR_NOT_INITIALIZED)?;
    if context::msg_sender() != admin {
        return Err(ERR_NOT_ADMIN);
    }
    let ora_reg = args.address(0).ok_or(-3)?;
    storage::set_address(KEY_ORA_REG, &ora_reg);
    ret::write_bool(true);
    Ok(())
}

fn handle_get_oracle_registry(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_ORA_REG).unwrap_or([0u8; 20]));
    Ok(())
}
fn handle_get_bond_ledger(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_BOND_LEDGER).unwrap_or([0u8; 20]));
    Ok(())
}
fn handle_get_bond_escrow(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_BOND_ESCROW).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_claim_demo_bond(_args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_valid_caller()?;
    let ck = demo_claim_key(&caller);
    let claims = storage::get_u64(ck.as_slice());
    if claims >= 4 {
        return Err(ERR_INVALID_PARAMS);
    }
    let bond_ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    let bond_escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    let accounted = storage::get_u64(KEY_TOTAL_ACCOUNTED);
    let esc_bal = call_balance_of(&bond_ledger, &bond_escrow);
    if esc_bal < accounted.saturating_add(DEMO_BOND_GRANT) {
        return Err(ERR_FAUCET_DEPLETED);
    }

    storage::set_u64(ck.as_slice(), claims + 1);
    let mut acct = load_rep_acct(&caller);
    acct.staked_bond = acct.staked_bond.saturating_add(DEMO_BOND_GRANT);
    save_rep_acct(&caller, &acct);
    storage::set_u64(KEY_TOTAL_ACCOUNTED, accounted.saturating_add(DEMO_BOND_GRANT));

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&DEMO_BOND_GRANT.to_be_bytes());
    ev[8..16].copy_from_slice(&acct.staked_bond.to_be_bytes());
    events::emit(&[EV_BOND_UPDATED, addr_topic(&caller)], &ev);
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

/// Permissionless deposit accounting: after transferring PUSD directly to `bondEscrow`,
/// a reporter calls `syncDepositedBond()` to credit the newly arrived balance!
fn handle_sync_deposited_bond(_args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_valid_caller()?;
    let bond_ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    let bond_escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    let accounted = storage::get_u64(KEY_TOTAL_ACCOUNTED);
    let esc_bal = call_balance_of(&bond_ledger, &bond_escrow);
    let delta = esc_bal.saturating_sub(accounted);
    if delta == 0 {
        return Err(ERR_INVALID_PARAMS);
    }

    let mut acct = load_rep_acct(&caller);
    acct.staked_bond = acct.staked_bond.saturating_add(delta);
    save_rep_acct(&caller, &acct);
    storage::set_u64(KEY_TOTAL_ACCOUNTED, esc_bal);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&delta.to_be_bytes());
    ev[8..16].copy_from_slice(&acct.staked_bond.to_be_bytes());
    events::emit(&[EV_BOND_UPDATED, addr_topic(&caller)], &ev);
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

fn handle_stake_bond(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_valid_caller()?;
    let amt = args.u64(0).ok_or(-3)?;
    if amt == 0 {
        return Err(ERR_INVALID_PARAMS);
    }
    let bond_ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    let bond_escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;
    let cd = CallEncoder::<128>::new(const { selector("dexTransfer(address,address,uint64)") })
        .push_address(&caller)
        .push_address(&bond_escrow)
        .push_u64(amt);
    let ok = call::call_bool(&bond_ledger, cd.as_slice())?;
    if !ok {
        return Err(-20);
    }

    let mut acct = load_rep_acct(&caller);
    acct.staked_bond = acct.staked_bond.saturating_add(amt);
    save_rep_acct(&caller, &acct);
    storage::set_u64(
        KEY_TOTAL_ACCOUNTED,
        storage::get_u64(KEY_TOTAL_ACCOUNTED).saturating_add(amt),
    );
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

fn handle_withdraw_bond(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_valid_caller()?;
    let amt = args.u64(0).ok_or(-3)?;
    let mut acct = load_rep_acct(&caller);
    if amt == 0 || amt > acct.staked_bond {
        return Err(ERR_INSUFFICIENT_BOND);
    }
    let bond_ledger = storage::get_address(KEY_BOND_LEDGER).ok_or(ERR_NOT_INITIALIZED)?;
    let bond_escrow = storage::get_address(KEY_BOND_ESCROW).ok_or(ERR_NOT_INITIALIZED)?;

    // Execute outbound transfer via `bondEscrow` Identity delegate (`transferBankBalance`)
    let cd = CallEncoder::<128>::new(
        const { selector("transferBankBalance(address,address,uint64)") },
    )
    .push_address(&bond_ledger)
    .push_address(&caller)
    .push_u64(amt);
    let _ = call::call_raw(&bond_escrow, cd.as_slice())?;

    acct.staked_bond -= amt;
    save_rep_acct(&caller, &acct);
    storage::set_u64(
        KEY_TOTAL_ACCOUNTED,
        storage::get_u64(KEY_TOTAL_ACCOUNTED).saturating_sub(amt),
    );
    ret::write_u64_word(acct.staked_bond);
    Ok(())
}

fn handle_get_reporter_stake(args: &CalldataReader) -> Result<(), i32> {
    let rep = args.address(0).ok_or(-3)?;
    let mut b = [0u8; REP_ACCT_BYTES];
    let _ = storage::get_into(rep_acct_key(&rep).as_slice(), &mut b);
    ret::write_abi_bytes(&b);
    Ok(())
}

fn handle_ensure_feed_init(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(ERR_NOT_INITIALIZED);
    }
    let caller = context::msg_sender();
    let ora_reg = storage::get_address(KEY_ORA_REG).unwrap_or([0u8; 20]);
    if caller != ora_reg {
        let id_reg = storage::get_address(KEY_ID_REG).ok_or(ERR_NOT_INITIALIZED)?;
        require_valid_identity(&id_reg, &caller)?;
    }

    let feed_id = args.bytes32(0).ok_or(-3)?;
    if load_feed_meta(&feed_id).is_some() {
        ret::write_bool(true);
        return Ok(());
    }

    let rules = args.u64(1).ok_or(-3)?;
    let expiry_block = args.u64(2).ok_or(-3)?;
    let min_bond = args.u64(3).ok_or(-3)?.max(100_000);
    let challenge_blocks = args.u64(4).ok_or(-3)?;
    let max_dev_x100 = args.u64(5).ok_or(-3)?;

    let schema_kind = ((rules >> 16) & 0xFF) as u8;
    let connector_kind = ((rules >> 8) & 0xFF) as u8;
    let quorum_m = ((rules & 0xFF) as u8).clamp(1, 9);
    if !(1..=3).contains(&schema_kind) {
        return Err(ERR_INVALID_PARAMS);
    }

    let meta = FeedMeta {
        status: FEED_STATUS_ACTIVE,
        schema_kind,
        connector_kind,
        quorum_m,
        slot_count: 0,
        active_count: 0,
        seq: 0,
        expiry_block,
        min_bond,
        challenge_blocks,
        quorum_block: 0,
        finalized_block: 0,
        max_deviation_x100: max_dev_x100,
        median_scalar_x100: 0,
        spread_x100: 0,
        bft_covariates: 0,
        consensus_outcome: 0,
        consensus_score_a: 0,
        consensus_score_b: 0,
        consensus_digest: [0u8; 32],
        history_total: 0,
    };
    save_feed_meta(&feed_id, &meta);
    ret::write_bool(true);
    Ok(())
}

fn handle_submit_scalar_stream(args: &CalldataReader) -> Result<(), i32> {
    let feed_id = args.bytes32(0).ok_or(-3)?;
    let val_x100 = args.u64(1).ok_or(-3)? as i64;
    let covariates = args.u64(2).ok_or(-3)?;
    let raw_digest = args.bytes32(3).ok_or(-3)?;

    let mut meta = load_feed_meta(&feed_id).ok_or(ERR_FEED_NOT_FOUND)?;
    if meta.schema_kind != SCHEMA_SCALAR_I64_STREAM {
        return Err(ERR_SCHEMA_MISMATCH);
    }
    if meta.status == FEED_STATUS_FINALIZED {
        return Err(ERR_FEED_NOT_ACTIVE);
    }

    let (caller, mut acct) = require_bonded_reporter(meta.min_bond)?;
    let cur_blk = context::block_number();
    let (slot_idx, mut slot) = find_or_allocate_slot(&feed_id, &mut meta, &caller)?;

    slot.has_live = 1;
    slot.scalar_x100 = val_x100;
    slot.covariates = covariates;
    slot.last_block = cur_blk;
    slot.raw_digest = raw_digest;
    save_slot(&feed_id, slot_idx, &slot);

    acct.reports_count = acct.reports_count.saturating_add(1);
    acct.last_active_block = cur_blk;
    save_rep_acct(&caller, &acct);

    // Recompute sorted BFT median, MAD spread, and median covariates across active slots
    let mut vals = [0i64; MAX_REPORTERS_PER_FEED];
    let mut c0 = [0i64; MAX_REPORTERS_PER_FEED];
    let mut c1 = [0i64; MAX_REPORTERS_PER_FEED];
    let mut c2 = [0i64; MAX_REPORTERS_PER_FEED];
    let mut c3 = [0i64; MAX_REPORTERS_PER_FEED];
    let mut n = 0usize;
    for i in 0..meta.slot_count {
        if let Some(s) = load_slot(&feed_id, i) {
            if s.has_live == 1 {
                vals[n] = s.scalar_x100;
                c0[n] = ((s.covariates >> 48) & 0xFFFF) as i64;
                c1[n] = ((s.covariates >> 32) & 0xFFFF) as i64;
                c2[n] = ((s.covariates >> 16) & 0xFFFF) as i64;
                c3[n] = (s.covariates & 0xFFFF) as i64;
                n += 1;
            }
        }
    }
    let (med, mad) = median_and_mad_i64(&mut vals[..n]);
    let (m0, _) = median_and_mad_i64(&mut c0[..n]);
    let (m1, _) = median_and_mad_i64(&mut c1[..n]);
    let (m2, _) = median_and_mad_i64(&mut c2[..n]);
    let (m3, _) = median_and_mad_i64(&mut c3[..n]);

    meta.active_count = n as u8;
    meta.median_scalar_x100 = med;
    meta.spread_x100 = mad;
    let bft_cov = ((m0 as u64 & 0xFFFF) << 48)
        | ((m1 as u64 & 0xFFFF) << 32)
        | ((m2 as u64 & 0xFFFF) << 16)
        | (m3 as u64 & 0xFFFF);
    meta.bft_covariates = bft_cov;
    meta.seq = meta.seq.saturating_add(1);
    append_scalar_history(&feed_id, &mut meta, cur_blk, med, mad, bft_cov);
    save_feed_meta(&feed_id, &meta);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&(med as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&mad.to_be_bytes());
    events::emit(&[EV_SCALAR_REPORTED, feed_id, addr_topic(&caller)], &ev);
    ret::write_u64_word(med as u64);
    Ok(())
}

fn handle_submit_final_scalar(args: &CalldataReader) -> Result<(), i32> {
    let feed_id = args.bytes32(0).ok_or(-3)?;
    let final_val = args.u64(1).ok_or(-3)? as i64;
    let raw_digest = args.bytes32(2).ok_or(-3)?;

    let mut meta = load_feed_meta(&feed_id).ok_or(ERR_FEED_NOT_FOUND)?;
    if meta.schema_kind != SCHEMA_SCALAR_I64_STREAM {
        return Err(ERR_SCHEMA_MISMATCH);
    }
    if meta.status == FEED_STATUS_FINALIZED {
        return Err(ERR_FEED_NOT_ACTIVE);
    }
    let cur_blk = context::block_number();
    if meta.expiry_block > 0 && cur_blk < meta.expiry_block {
        return Err(ERR_TOO_EARLY);
    }

    let (caller, mut acct) = require_bonded_reporter(meta.min_bond)?;
    let (slot_idx, mut slot) = find_or_allocate_slot(&feed_id, &mut meta, &caller)?;
    slot.has_final = 1;
    slot.final_scalar_x100 = final_val;
    slot.last_block = cur_blk;
    slot.raw_digest = raw_digest;
    save_slot(&feed_id, slot_idx, &slot);

    acct.reports_count = acct.reports_count.saturating_add(1);
    acct.last_active_block = cur_blk;
    save_rep_acct(&caller, &acct);

    let mut finals = [0i64; MAX_REPORTERS_PER_FEED];
    let mut f_cnt = 0usize;
    for i in 0..meta.slot_count {
        if let Some(s) = load_slot(&feed_id, i) {
            if s.has_final == 1 {
                finals[f_cnt] = s.final_scalar_x100;
                f_cnt += 1;
            }
        }
    }
    if f_cnt >= meta.quorum_m as usize {
        let (med, mad) = median_and_mad_i64(&mut finals[..f_cnt]);
        meta.median_scalar_x100 = med;
        meta.spread_x100 = mad;
        if meta.status == FEED_STATUS_ACTIVE {
            meta.status = FEED_STATUS_QUORUM_REACHED;
            meta.quorum_block = cur_blk;
        }
    }
    save_feed_meta(&feed_id, &meta);
    ret::write_bool(true);
    Ok(())
}

fn handle_submit_discrete_outcome(args: &CalldataReader) -> Result<(), i32> {
    let feed_id = args.bytes32(0).ok_or(-3)?;
    let outcome_code = args.u64(1).ok_or(-3)? as u16;
    let score_a = args.u64(2).ok_or(-3)? as i32;
    let score_b = args.u64(3).ok_or(-3)? as i32;
    let raw_digest = args.bytes32(4).ok_or(-3)?;

    let mut meta = load_feed_meta(&feed_id).ok_or(ERR_FEED_NOT_FOUND)?;
    if meta.schema_kind != SCHEMA_DISCRETE_OUTCOME {
        return Err(ERR_SCHEMA_MISMATCH);
    }
    if meta.status == FEED_STATUS_FINALIZED {
        return Err(ERR_FEED_NOT_ACTIVE);
    }

    let (caller, mut acct) = require_bonded_reporter(meta.min_bond)?;
    let cur_blk = context::block_number();
    let (slot_idx, mut slot) = find_or_allocate_slot(&feed_id, &mut meta, &caller)?;
    slot.has_live = 1;
    slot.has_final = 1;
    slot.outcome_code = outcome_code;
    slot.score_a = score_a;
    slot.score_b = score_b;
    slot.last_block = cur_blk;
    slot.raw_digest = raw_digest;
    save_slot(&feed_id, slot_idx, &slot);

    acct.reports_count = acct.reports_count.saturating_add(1);
    acct.last_active_block = cur_blk;
    save_rep_acct(&caller, &acct);

    // Check M-of-N exact tuple agreement
    let mut slots = [None; MAX_REPORTERS_PER_FEED];
    let mut active = 0u8;
    for i in 0..meta.slot_count {
        slots[i as usize] = load_slot(&feed_id, i);
        if slots[i as usize].map(|s| s.has_final == 1).unwrap_or(false) {
            active += 1;
        }
    }
    meta.active_count = active;
    meta.seq = meta.seq.saturating_add(1);

    for i in 0..(meta.slot_count as usize) {
        let Some(si) = slots[i] else { continue };
        if si.has_final != 1 {
            continue;
        }
        let mut agree = 0u8;
        for sj in slots.iter().take(meta.slot_count as usize).flatten() {
            if sj.has_final == 1
                && sj.outcome_code == si.outcome_code
                && sj.score_a == si.score_a
                && sj.score_b == si.score_b
            {
                agree += 1;
            }
        }
        if agree >= meta.quorum_m {
            meta.consensus_outcome = si.outcome_code;
            meta.consensus_score_a = si.score_a;
            meta.consensus_score_b = si.score_b;
            if meta.status == FEED_STATUS_ACTIVE {
                meta.status = FEED_STATUS_QUORUM_REACHED;
                meta.quorum_block = cur_blk;
            }
            break;
        }
    }
    save_feed_meta(&feed_id, &meta);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&(outcome_code as u64).to_be_bytes());
    ev[8..12].copy_from_slice(&score_a.to_be_bytes());
    ev[12..16].copy_from_slice(&score_b.to_be_bytes());
    events::emit(&[EV_OUTCOME_REPORTED, feed_id, addr_topic(&caller)], &ev);
    ret::write_bool(true);
    Ok(())
}

fn handle_submit_digest_attestation(args: &CalldataReader) -> Result<(), i32> {
    let feed_id = args.bytes32(0).ok_or(-3)?;
    let attested_root = args.bytes32(1).ok_or(-3)?;
    let raw_digest = args.bytes32(2).ok_or(-3)?;

    let mut meta = load_feed_meta(&feed_id).ok_or(ERR_FEED_NOT_FOUND)?;
    if meta.schema_kind != SCHEMA_BYTES32_DIGEST {
        return Err(ERR_SCHEMA_MISMATCH);
    }
    if meta.status == FEED_STATUS_FINALIZED {
        return Err(ERR_FEED_NOT_ACTIVE);
    }

    let (caller, mut acct) = require_bonded_reporter(meta.min_bond)?;
    let cur_blk = context::block_number();
    let (slot_idx, mut slot) = find_or_allocate_slot(&feed_id, &mut meta, &caller)?;
    slot.has_live = 1;
    slot.has_final = 1;
    slot.attested_root = attested_root;
    slot.last_block = cur_blk;
    slot.raw_digest = raw_digest;
    save_slot(&feed_id, slot_idx, &slot);

    acct.reports_count = acct.reports_count.saturating_add(1);
    acct.last_active_block = cur_blk;
    save_rep_acct(&caller, &acct);

    let mut slots = [None; MAX_REPORTERS_PER_FEED];
    let mut active = 0u8;
    for i in 0..meta.slot_count {
        slots[i as usize] = load_slot(&feed_id, i);
        if slots[i as usize].map(|s| s.has_final == 1).unwrap_or(false) {
            active += 1;
        }
    }
    meta.active_count = active;
    meta.seq = meta.seq.saturating_add(1);

    for i in 0..(meta.slot_count as usize) {
        let Some(si) = slots[i] else { continue };
        if si.has_final != 1 {
            continue;
        }
        let mut agree = 0u8;
        for sj in slots.iter().take(meta.slot_count as usize).flatten() {
            if sj.has_final == 1 && sj.attested_root == si.attested_root {
                agree += 1;
            }
        }
        if agree >= meta.quorum_m {
            meta.consensus_digest = si.attested_root;
            if meta.status == FEED_STATUS_ACTIVE {
                meta.status = FEED_STATUS_QUORUM_REACHED;
                meta.quorum_block = cur_blk;
            }
            break;
        }
    }
    save_feed_meta(&feed_id, &meta);

    events::emit(&[EV_DIGEST_REPORTED, feed_id, addr_topic(&caller)], &attested_root);
    ret::write_bool(true);
    Ok(())
}

fn handle_finalize_feed(args: &CalldataReader) -> Result<(), i32> {
    let _caller = ensure_valid_caller()?;
    let feed_id = args.bytes32(0).ok_or(-3)?;
    let mut meta = load_feed_meta(&feed_id).ok_or(ERR_FEED_NOT_FOUND)?;
    if meta.status != FEED_STATUS_QUORUM_REACHED {
        return Err(ERR_QUORUM_NOT_MET);
    }
    let cur_blk = context::block_number();
    if cur_blk < meta.quorum_block.saturating_add(meta.challenge_blocks) {
        return Err(ERR_CHALLENGE_OPEN);
    }

    // Slash 50% of staked bond from any outlier reporter
    for i in 0..meta.slot_count {
        let Some(mut s) = load_slot(&feed_id, i) else { continue };
        if s.has_final != 1 {
            continue;
        }
        let is_outlier = match meta.schema_kind {
            SCHEMA_SCALAR_I64_STREAM => {
                meta.max_deviation_x100 > 0
                    && (s.final_scalar_x100 as i128 - meta.median_scalar_x100 as i128)
                        .unsigned_abs()
                        > meta.max_deviation_x100 as u128
            }
            SCHEMA_DISCRETE_OUTCOME => {
                s.outcome_code != meta.consensus_outcome
                    || s.score_a != meta.consensus_score_a
                    || s.score_b != meta.consensus_score_b
            }
            SCHEMA_BYTES32_DIGEST => s.attested_root != meta.consensus_digest,
            _ => false,
        };
        if is_outlier && s.slashed == 0 {
            s.slashed = 1;
            save_slot(&feed_id, i, &s);
            slash_reporter_half_bond(&s.reporter);
        }
    }

    meta.status = FEED_STATUS_FINALIZED;
    meta.finalized_block = cur_blk;
    save_feed_meta(&feed_id, &meta);

    let mut ev = [0u8; 8];
    ev.copy_from_slice(&(meta.median_scalar_x100 as u64).to_be_bytes());
    events::emit(&[EV_FINALIZED, feed_id, meta.consensus_digest], &ev);
    ret::write_bool(true);
    Ok(())
}

fn handle_get_reporter_cursor(args: &CalldataReader) -> Result<(), i32> {
    let feed_id = args.bytes32(0).ok_or(-3)?;
    let reporter = args.address(1).ok_or(-3)?;
    let Some(meta) = load_feed_meta(&feed_id) else {
        ret::write_u64_word(0);
        return Ok(());
    };
    for i in 0..meta.slot_count {
        if let Some(s) = load_slot(&feed_id, i) {
            if s.reporter == reporter {
                let packed = (s.last_block << 8) | (s.has_final as u64 & 0xFF);
                ret::write_u64_word(packed);
                return Ok(());
            }
        }
    }
    ret::write_u64_word(0);
    Ok(())
}

fn encode_feed_state_header(m: Option<&FeedMeta>, out: &mut [u8; 160]) {
    *out = [0u8; 160];
    let Some(m) = m else { return };
    out[0] = 1;
    out[1] = m.status;
    out[2] = m.schema_kind;
    out[3] = m.connector_kind;
    out[4] = m.quorum_m;
    out[5] = m.slot_count;
    out[6] = m.active_count;
    out[8..10].copy_from_slice(&m.consensus_outcome.to_be_bytes());
    out[12..16].copy_from_slice(&m.consensus_score_a.to_be_bytes());
    out[16..20].copy_from_slice(&m.consensus_score_b.to_be_bytes());
    out[24..32].copy_from_slice(&m.seq.to_be_bytes());
    out[32..40].copy_from_slice(&m.expiry_block.to_be_bytes());
    out[40..48].copy_from_slice(&m.quorum_block.to_be_bytes());
    out[48..56].copy_from_slice(&m.finalized_block.to_be_bytes());
    out[56..64].copy_from_slice(&(m.median_scalar_x100 as u64).to_be_bytes());
    out[64..72].copy_from_slice(&m.spread_x100.to_be_bytes());
    out[72..80].copy_from_slice(&m.bft_covariates.to_be_bytes());
    out[80..88].copy_from_slice(&m.min_bond.to_be_bytes());
    out[88..96].copy_from_slice(&m.max_deviation_x100.to_be_bytes());
    out[96..128].copy_from_slice(&m.consensus_digest);
    out[128..136].copy_from_slice(&m.history_total.to_be_bytes());
}

fn handle_get_feed_state(args: &CalldataReader) -> Result<(), i32> {
    let feed_id = args.bytes32(0).ok_or(-3)?;
    let meta = load_feed_meta(&feed_id);
    let mut hdr = [0u8; 160];
    encode_feed_state_header(meta.as_ref(), &mut hdr);
    ret::write_abi_bytes(&hdr);
    Ok(())
}

fn handle_get_feed_details(args: &CalldataReader) -> Result<(), i32> {
    let feed_id = args.bytes32(0).ok_or(-3)?;
    with_view_buf(|out| {
        let Some(m) = load_feed_meta(&feed_id) else {
            out[0..160].fill(0);
            ret::write_abi_bytes(&out[..160]);
            return Ok(());
        };
        let mut hdr = [0u8; 160];
        encode_feed_state_header(Some(&m), &mut hdr);
        out[0..160].copy_from_slice(&hdr);

        let mut pos = 164usize;
        let mut rep_written = 0u16;
        for i in 0..m.slot_count {
            if let Some(s) = load_slot(&feed_id, i) {
                if pos + 96 > out.len() {
                    break;
                }
                out[pos..pos + 20].copy_from_slice(&s.reporter);
                out[pos + 20] = s.has_live;
                out[pos + 21] = s.has_final;
                out[pos + 22] = s.slashed;
                out[pos + 24..pos + 26].copy_from_slice(&s.outcome_code.to_be_bytes());
                out[pos + 26..pos + 30].copy_from_slice(&s.score_a.to_be_bytes());
                out[pos + 30..pos + 34].copy_from_slice(&s.score_b.to_be_bytes());
                out[pos + 34..pos + 42].copy_from_slice(&(s.scalar_x100 as u64).to_be_bytes());
                out[pos + 42..pos + 50].copy_from_slice(&s.covariates.to_be_bytes());
                out[pos + 50..pos + 58].copy_from_slice(&s.last_block.to_be_bytes());
                out[pos + 64..pos + 96].copy_from_slice(&s.raw_digest);
                pos += 96;
                rep_written += 1;
            }
        }

        let hist_cnt = (m.history_total as usize).min(HISTORY_RING_CAP);
        let start_seq = m.history_total.saturating_sub(hist_cnt as u64);
        let mut hist_written = 0u16;
        for i in 0..hist_cnt {
            if pos + HIST_BYTES > out.len() {
                break;
            }
            let rp = ((start_seq + i as u64) % (HISTORY_RING_CAP as u64)) as u8;
            let mut hb = [0u8; HIST_BYTES];
            if storage::get_into(feed_hist_key(&feed_id, rp).as_slice(), &mut hb) == Some(HIST_BYTES) {
                out[pos..pos + HIST_BYTES].copy_from_slice(&hb);
                pos += HIST_BYTES;
                hist_written += 1;
            }
        }

        out[160..162].copy_from_slice(&rep_written.to_be_bytes());
        out[162..164].copy_from_slice(&hist_written.to_be_bytes());
        ret::write_abi_bytes(&out[..pos]);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bft_median_and_mad_resists_extreme_rogue_outlier() {
        // 4 honest agencies around 134.80 (USD/SGD * 100 = 135), 1 rogue attacker submitting 999999!
        let mut vals = [13450, 13480, 999_999, 13470, 13490];
        let (med, mad) = median_and_mad_i64(&mut vals);
        assert_eq!(med, 13480);
        assert_eq!(mad, 10);
    }
}
