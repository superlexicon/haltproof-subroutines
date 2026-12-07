//! Institutional Asset Ledger **Haltproof Subroutine (HPS)** built with `hps-sdk`.
//!
//! Implements the four core Asset Ledger capabilities across the HPS governance suite:
//! 1. **Verified Identity Ownership Map**: Maps valid `Identity` HPS addresses (verified live
//!    against `IdentityRegistry.isValidIdentity(address)`) to integer `u64` asset balances.
//!    All state-changing calls must originate from a valid `Identity` HPS (`msg.sender`).
//! 2. **Process-Driven Permissions / Authorizations Map**: Maps each state-changing action key
//!    (`ACTION_ISSUE`, `ACTION_CANCEL`, `ACTION_TRANSFER`, `ACTION_APPROVE`, `ACTION_SUPER`)
//!    to `(constitutionHps, policyId)` — supporting multi-stage sequential (`Group A -> Group B`)
//!    and weighted-joint processes defined in `Constitution`, single-oracle policies, and
//!    `POLICY_HOLDER_SELF` holder-signed one-time authorizations.
//! 3. **Private Generic Internal `internal_debit` & `internal_credit` Primitives**: Unexported
//!    internal balance primitives invoked exclusively by public functions (`issue`, `cancel`,
//!    `transfer`, and allowance-backed `transferFrom`). Every public state-changing invocation
//!    requires and consumes a specific, finalized, timely, **one-time-use `Authorization` HPS**.
//! 4. **Genesis Allocations & `SUPER`-Authorized Governance**: Supports initializing with an
//!    initial map of valid Identities + balances AND a complete setup of permissions, plus
//!    updating any permission rule (`setPermission`) gated by a `SUPER` `Authorization` process.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::{
    compute_sha_doc_hash, is_authorized_charter_module, oracle_policy_id,
    query_charter_equity_module, require_approved_hfs_code_hash,
    require_provisioned_or_valid_identity, require_valid_identity,
    validate_charter_capital_auth, verify_and_consume_auction_auth, verify_and_consume_auth,
    verify_and_consume_issuance_auction_auth, ActionHasher, AuctionOrder, ACTION_APPROVE,
    ACTION_CANCEL, ACTION_ISSUE, ACTION_SET_ATTACHED_DEX, ACTION_SUPER, ACTION_TRANSFER,
    CAP_EQUITY_SETTLEMENT, CAP_MERCHANT_PAYMENT, ERR_CONSTITUTION_MISMATCH,
    ERR_DEX_FORBIDDEN_ON_SHARES, ERR_DEX_NOT_ATTACHED, ERR_FRACTIONAL_SHARE_WIPEOUT,
    ERR_NO_BIDS_IN_STAGE, ERR_NO_CROSSING_ORDERS, ERR_UNAUTHORIZED_MODULE, ERR_WRONG_AUCTION_STEP,
    HFS_TYPE_IFRS_LEDGER, MAX_AUCTION_ORDERS, POLICY_HOLDER_SELF, POLICY_SHARE_ISSUANCE_AUCTION,
    POLICY_SHARE_TRANSFER_AUCTION,
};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::vrf::{
    he_add_ciphertexts, he_sub_ciphertexts, verify_ed25519_schnorr, verify_he_range_u24,
    verify_he_sum_equals_u64, CONF_RANGE_PROOF_BYTES, ED25519_BASEPOINT_BYTES,
    IDENTITY_CIPHERTEXT_64, IDENTITY_POINT_BYTES,
};
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

const LEDGER_INITIALIZED: [u8; 32] = event_topic("LedgerInitialized(address,uint64,uint64)");
const CONSTITUTION_PINNED: [u8; 32] = event_topic("ConstitutionPinned(address)");
const CREDIT_TOPIC: [u8; 32] = event_topic("Credited(address,uint64,uint64)");
const DEBIT_TOPIC: [u8; 32] = event_topic("Debited(address,uint64,uint64)");
const ISSUED_TOPIC: [u8; 32] = event_topic("AssetIssued(address,uint64,uint64,address)");
const CANCELLED_TOPIC: [u8; 32] = event_topic("AssetCancelled(address,uint64,uint64,address)");
const TRANSFER_TOPIC: [u8; 32] = event_topic("Transfer(address,address,uint64)");
const APPROVAL_TOPIC: [u8; 32] = event_topic("Approval(address,address,uint64)");
const PERMISSION_SET_TOPIC: [u8; 32] =
    event_topic("PermissionUpdated(bytes32,address,bytes32,address)");
const DEX_ATTACHED_TOPIC: [u8; 32] = event_topic("DexAttached(address,address)");
const AUCTION_SETTLED_TOPIC: [u8; 32] =
    event_topic("AuctionTransferSettled(address,uint64,uint64,uint64,uint64,uint64,uint64)");
const AUCTION_BUYER_FILLED: [u8; 32] =
    event_topic("AuctionBuyerFilled(address,uint64,uint64,uint64)");
const AUCTION_SELLER_FILLED: [u8; 32] =
    event_topic("AuctionSellerFilled(address,uint64,uint64,uint64,uint64)");
const SHARE_SPLIT_TOPIC: [u8; 32] = event_topic("ShareSplitApplied(uint64,uint64,uint64)");
const SHARE_REVERSE_SPLIT_TOPIC: [u8; 32] =
    event_topic("ShareReverseSplitApplied(uint64,uint64,uint64)");
const SHIELDED_NOTE_MINTED: [u8; 32] =
    event_topic("ShieldedNoteMinted(uint64,bytes32,bytes32)");
const SHIELDED_BATCH_FUNDED: [u8; 32] =
    event_topic("ShieldedBatchFunded(address,bytes32,uint64,uint64,uint64)");
const SHIELDED_NOTE_SPENT: [u8; 32] =
    event_topic("ShieldedNoteSpent(uint64,bytes32,uint64)");
const SHIELDED_SWEEP_TOPIC: [u8; 32] =
    event_topic("ShieldedNotesSwept(address,uint64,uint64)");

const KEY_INIT: &[u8] = b"meta:init";
const KEY_CREATOR: &[u8] = b"meta:creator";
const KEY_REGISTRY: &[u8] = b"meta:registry";
const KEY_HFS_REGISTRY: &[u8] = b"meta:hfs_reg";
const KEY_CONSTITUTION: &[u8] = b"meta:constitution";
const KEY_ATTACHED_DEX: &[u8] = b"meta:dex";
const KEY_SYMBOL: &[u8] = b"meta:symbol";
const KEY_DECIMALS: &[u8] = b"meta:decimals";
const KEY_SUPPLY: &[u8] = b"meta:supply";
const KEY_HOLDER_COUNT: &[u8] = b"meta:holders";
const KEY_EVER_HOLDERS: &[u8] = b"meta:ever_hld";
const KEY_LAST_AUC_PRICE: &[u8] = b"meta:auc_price";
const KEY_LAST_AUC_QTY: &[u8] = b"meta:auc_qty";
const KEY_LAST_AUC_BUY_DEMAND: &[u8] = b"meta:auc_buy_q";
const KEY_LAST_AUC_SELL_SUPPLY: &[u8] = b"meta:auc_sell_q";
const KEY_SHIELDED_SUPPLY: &[u8] = b"shd:supply";
const KEY_SHIELDED_NOTE_CNT: &[u8] = b"shd:ncnt";

pub const ERR_SHIELDED_FORBIDDEN_ON_SHARES: i32 = -78;
pub const ERR_SHIELDED_PROOF_INVALID: i32 = -79;
pub const ERR_SHIELDED_NOTE_NOT_FOUND_OR_SPENT: i32 = -80;
pub const ERR_SHIELDED_NULLIFIER_USED: i32 = -81;
const MAX_SHIELDED_BATCH_SLOTS: usize = 12;
const MAX_NOTE_ENVELOPE_BYTES: usize = 256;
const FIXED_SHIELDED_NOTE_HDR: usize = 153; // [spent:1][audit_pk:32][claim_lock:32][ct64:64][batch_tag:16][blk:8]

hps_entry! {
    "initialize(address,string,uint64,bytes,bytes)"         => handle_initialize,
    "setHfsRegistry(address)"                               => handle_set_hfs_registry,
    "hfsRegistry()"                                         => handle_hfs_registry,
    "mintShieldedNote(address,uint64,bytes32,bytes32,bytes,bytes,bytes,address)" => handle_mint_shielded_note,
    "mintShieldedBatchDirect(bytes32,uint64,bytes32,bytes,bytes,bytes)"          => handle_mint_shielded_batch_direct,
    "fundVerifiedShieldedBatch(bytes32,uint64,bytes32,bytes,bytes,address)"      => handle_fund_verified_shielded_batch,
    "spendOrRedeemShieldedNote(uint64,bytes32,uint64,address,bytes32,bytes32,bytes,bytes,bytes)" => handle_spend_or_redeem_shielded_note,
    "sweepShieldedNotes(bytes,uint64,address,bytes32,bytes)"                     => handle_sweep_shielded_notes,
    "shieldedPoolSupply()"                                  => handle_shielded_pool_supply,
    "shieldedNoteCount()"                                   => handle_shielded_note_count,
    "isNullifierUsed(bytes32)"                              => handle_is_nullifier_used,
    "getShieldedNote(uint64)"                               => handle_get_shielded_note,
    "getShieldedNotesSlice(uint64,uint64)"                  => handle_get_shielded_notes_slice,
    "issue(address,uint64,address)"                         => handle_issue,
    "cancel(address,uint64,address)"                        => handle_cancel,
    "transfer(address,address,uint64,address)"              => handle_transfer,
    "transferDirect(address,uint64)"                        => handle_transfer_direct,
    "charterModuleClearTransfer(address,address,uint64)"    => handle_constitution_clear_transfer,
    "charterModuleIssue(address,uint64)"                    => handle_constitution_issue,
    "charterModuleCancel(address,uint64)"                   => handle_constitution_cancel,
    "charterModuleSplit(uint64)"                            => handle_charter_module_split,
    "charterModuleReverseSplit(uint64)"                     => handle_charter_module_reverse_split,
    "constitutionClearTransfer(address,address,uint64)"     => handle_constitution_clear_transfer,
    "constitutionIssue(address,uint64)"                     => handle_constitution_issue,
    "constitutionCancel(address,uint64)"                    => handle_constitution_cancel,
    "setAttachedDex(address,address)"                       => handle_set_attached_dex,
    "dexTransfer(address,address,uint64)"                   => handle_dex_transfer,
    "settleTransferAuction(address)"                        => handle_settle_transfer_auction,
    "settleIssuanceAuction(address)"                        => handle_settle_issuance_auction,
    "approve(address,uint64,address)"                       => handle_approve,
    "transferFrom(address,address,uint64)"                  => handle_transfer_from,
    "setPermission(bytes32,address,bytes32,address)"        => handle_set_permission,
    "balanceOf(address)"                                    => handle_balance_of,
    "allowance(address,address)"                            => handle_allowance,
    "totalSupply()"                                         => handle_total_supply,
    "totalOutstanding()"                                    => handle_total_supply,
    "holderCount()"                                         => handle_holder_count,
    "registeredHolderCount()"                               => handle_registered_holder_count,
    "registeredHolderAt(uint64)"                            => handle_registered_holder_at,
    "decimals()"                                            => handle_decimals,
    "symbol()"                                              => handle_symbol,
    "identityRegistry()"                                    => handle_identity_registry,
    "associatedCharter()"                                   => handle_associated_constitution,
    "associatedConstitution()"                              => handle_associated_constitution,
    "attachedDex()"                                         => handle_attached_dex,
    "getPermission(bytes32)"                                => handle_get_permission,
    "lastAuctionSettlement()"                               => handle_last_auction_settlement,
    "hashIssue(address,uint64)"                             => handle_hash_issue,
    "hashCancel(address,uint64)"                            => handle_hash_cancel,
    "hashTransfer(address,address,uint64)"                  => handle_hash_transfer,
    "hashApprove(address,address,uint64)"                   => handle_hash_approve,
    "hashSetPermission(bytes32,address,bytes32)"            => handle_hash_set_permission,
    "hashSetAttachedDex(address)"                           => handle_hash_set_attached_dex,
    "setAuthorizedClearer(address,bool,address)"            => handle_set_authorized_clearer,
    "isAuthorizedClearer(address)"                          => handle_is_authorized_clearer,
}

#[derive(Clone, Copy)]
struct PermissionRule {
    configured: bool,
    constitution: [u8; 20],
    policy_id: [u8; 32],
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

fn balance_key(identity: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"bal:").push(identity)
}

fn holder_seen_key(identity: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"hld:").push(identity)
}

fn holder_ever_key(identity: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"hev:").push(identity)
}

fn holder_index_key(idx: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"hix:").push_u64_le(idx)
}

fn allowance_key(owner: &[u8; 20], spender: &[u8; 20]) -> KeyBuilder<64> {
    KeyBuilder::<64>::new()
        .push(b"alw:")
        .push(owner)
        .push(spender)
}

fn perm_key(action_key: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"prm:").push(action_key)
}

fn authorized_clearer_key(clearer: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"clr:").push(clearer)
}

fn load_permission(action_key: &[u8; 32]) -> Option<PermissionRule> {
    let pk = perm_key(action_key);
    let mut raw = [0u8; 53];
    match storage::get_into(pk.as_slice(), &mut raw) {
        Some(53) if raw[0] == 1 => {
            let mut constitution = [0u8; 20];
            constitution.copy_from_slice(&raw[1..21]);
            let mut policy_id = [0u8; 32];
            policy_id.copy_from_slice(&raw[21..53]);
            Some(PermissionRule {
                configured: true,
                constitution,
                policy_id,
            })
        }
        _ => None,
    }
}

fn store_permission(action_key: &[u8; 32], constitution: &[u8; 20], policy_id: &[u8; 32]) {
    let pk = perm_key(action_key);
    let mut raw = [0u8; 53];
    raw[0] = 1;
    raw[1..21].copy_from_slice(constitution);
    raw[21..53].copy_from_slice(policy_id);
    storage::set(pk.as_slice(), &raw);
}

// ============================================================================
// Private Generic Internal `internal_credit` and `internal_debit` Primitives
// (Never exported in `hps_entry!`; callable solely by authorized public entrypoints)
// ============================================================================

fn internal_credit(identity: &[u8; 20], amount: u64) -> Result<u64, i32> {
    if *identity == [0u8; 20] || amount == 0 {
        return Err(-14);
    }
    let bk = balance_key(identity);
    let prev = storage::get_u64(bk.as_slice());
    let next = prev.checked_add(amount).ok_or(-15)?;
    storage::set_u64(bk.as_slice(), next);

    let hk = holder_seen_key(identity);
    if storage::get_u64(hk.as_slice()) == 0 {
        storage::set_u64(hk.as_slice(), 1);
        let cnt = storage::get_u64(KEY_HOLDER_COUNT);
        storage::set_u64(KEY_HOLDER_COUNT, cnt + 1);
    }

    let hev = holder_ever_key(identity);
    if storage::get_u64(hev.as_slice()) == 0 {
        let e_idx = storage::get_u64(KEY_EVER_HOLDERS);
        storage::set_u64(hev.as_slice(), 1);
        storage::set_address(holder_index_key(e_idx).as_slice(), identity);
        storage::set_u64(KEY_EVER_HOLDERS, e_idx + 1);
    }

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&amount.to_be_bytes());
    ev[8..16].copy_from_slice(&next.to_be_bytes());
    events::emit(&[CREDIT_TOPIC, addr_topic(identity)], &ev);
    Ok(next)
}

fn internal_debit(identity: &[u8; 20], amount: u64) -> Result<u64, i32> {
    if *identity == [0u8; 20] || amount == 0 {
        return Err(-14);
    }
    let bk = balance_key(identity);
    let prev = storage::get_u64(bk.as_slice());
    if prev < amount {
        return Err(-16); // insufficient balance
    }
    let next = prev - amount;
    storage::set_u64(bk.as_slice(), next);

    if next == 0 {
        let hk = holder_seen_key(identity);
        if storage::get_u64(hk.as_slice()) == 1 {
            storage::set_u64(hk.as_slice(), 0);
            let cnt = storage::get_u64(KEY_HOLDER_COUNT);
            storage::set_u64(KEY_HOLDER_COUNT, cnt.saturating_sub(1));
        }
    }

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&amount.to_be_bytes());
    ev[8..16].copy_from_slice(&next.to_be_bytes());
    events::emit(&[DEBIT_TOPIC, addr_topic(identity)], &ev);
    Ok(next)
}

// ============================================================================
// Action-Hash Commitments & Authorization Verification
// ============================================================================

fn compute_issue_hash(to_identity: &[u8; 20], amount: u64) -> [u8; 32] {
    ActionHasher::<128>::new(&context::self_address(), &ACTION_ISSUE)
        .push_address(to_identity)
        .push_u64(amount)
        .finish()
}

fn compute_cancel_hash(from_identity: &[u8; 20], amount: u64) -> [u8; 32] {
    ActionHasher::<128>::new(&context::self_address(), &ACTION_CANCEL)
        .push_address(from_identity)
        .push_u64(amount)
        .finish()
}

fn compute_transfer_hash(
    from_identity: &[u8; 20],
    to_identity: &[u8; 20],
    amount: u64,
) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &ACTION_TRANSFER)
        .push_address(from_identity)
        .push_address(to_identity)
        .push_u64(amount)
        .finish()
}

fn compute_approve_hash(
    owner_identity: &[u8; 20],
    spender: &[u8; 20],
    amount: u64,
) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &ACTION_APPROVE)
        .push_address(owner_identity)
        .push_address(spender)
        .push_u64(amount)
        .finish()
}

fn compute_set_perm_hash(
    action_key: &[u8; 32],
    constitution: &[u8; 20],
    policy_id: &[u8; 32],
) -> [u8; 32] {
    ActionHasher::<192>::new(&context::self_address(), &ACTION_SUPER)
        .push_bytes32(action_key)
        .push_address(constitution)
        .push_bytes32(policy_id)
        .finish()
}

fn compute_set_attached_dex_hash(dex_hps: &[u8; 20]) -> [u8; 32] {
    ActionHasher::<128>::new(&context::self_address(), &ACTION_SET_ATTACHED_DEX)
        .push_address(dex_hps)
        .finish()
}

fn ensure_initialized_and_valid_caller() -> Result<([u8; 20], [u8; 20]), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-10)?;
    let caller = context::msg_sender();
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    let is_trusted_module = pinned_con != [0u8; 20]
        && (caller == pinned_con
            || is_authorized_charter_module(&pinned_con, &caller, &CAP_EQUITY_SETTLEMENT));
    if !is_trusted_module {
        require_valid_identity(&registry, &caller)?;
    }
    Ok((registry, caller))
}

fn require_and_consume_permission(
    registry: &[u8; 20],
    action_key: &[u8; 32],
    subject_holder: Option<&[u8; 20]>,
    action_hash: &[u8; 32],
    auth_obj: &[u8; 20],
    caller_identity: &[u8; 20],
) -> Result<(), i32> {
    let rule = load_permission(action_key).ok_or(-13)?; // permission not configured for action
    if *action_key == ACTION_TRANSFER
        && rule.constitution == [0u8; 20]
        && rule.policy_id == POLICY_HOLDER_SELF
        && *auth_obj == [0u8; 20]
    {
        // On bank-account ledgers (`POLICY_HOLDER_SELF`), a verified client Identity can sign and
        // submit a transfer directly (`authObj == 0x0`) when `caller == fromIdentity`.
        let holder = subject_holder.ok_or(-13)?;
        if caller_identity == holder {
            return Ok(());
        }
        return Err(-65);
    }
    let (expected_con, expected_pol) =
        if rule.constitution == [0u8; 20] && rule.policy_id == POLICY_HOLDER_SELF {
            let holder = subject_holder.ok_or(-13)?;
            ([0u8; 20], oracle_policy_id(holder))
        } else {
            (rule.constitution, rule.policy_id)
        };
    verify_and_consume_auth(
        registry,
        auth_obj,
        &expected_con,
        &expected_pol,
        action_hash,
        caller_identity,
    )
}

// ============================================================================
// Public Entrypoints
// ============================================================================

/// Initialize Asset Ledger with:
/// - `identityRegistry`: Verified Identity Register HPS address
/// - `symbol`: UTF-8 asset ticker (`1..=32` bytes)
/// - `decimals`: integer display decimals
/// - `initialAllocations`: `N * 28` bytes of `[identity: 20B][balance: u64 BE]`
/// - `initialPermissions`: `M * 84` bytes of `[actionKey: 32B][constitution: 20B][policyId: 32B]`
///   (must include `ACTION_SUPER` so future permission updates require `SUPER` authorization).
fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-11); // already initialized
    }
    let registry = args.address(0).ok_or(-3)?;
    let symbol = args.dynamic_bytes(1).ok_or(-3)?;
    let decimals = args.u64(2).ok_or(-3)?;
    let initial_allocs = args.dynamic_bytes(3).ok_or(-3)?;
    let initial_perms = args.dynamic_bytes(4).ok_or(-3)?;

    if registry == [0u8; 20]
        || symbol.is_empty()
        || symbol.len() > 32
        || initial_allocs.len() % 28 != 0
        || initial_perms.is_empty()
        || initial_perms.len() % 84 != 0
    {
        return Err(-12);
    }

    // Calling initializer must itself be a valid Identity in `IdentityRegistry`.
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    // 1. Validate & populate initial permissions map (must configure ACTION_SUPER and bind at most ONE Constitution HPS).
    let mut has_super = false;
    let mut pinned_constitution = [0u8; 20];
    let mut p_off = 0usize;
    while p_off < initial_perms.len() {
        let mut act = [0u8; 32];
        act.copy_from_slice(&initial_perms[p_off..p_off + 32]);
        let mut con = [0u8; 20];
        con.copy_from_slice(&initial_perms[p_off + 32..p_off + 52]);
        let mut pol = [0u8; 32];
        pol.copy_from_slice(&initial_perms[p_off + 52..p_off + 84]);
        p_off += 84;

        if act == [0u8; 32] || pol == [0u8; 32] {
            return Err(-12);
        }
        if con != [0u8; 20] {
            if pinned_constitution == [0u8; 20] {
                pinned_constitution = con;
            } else if pinned_constitution != con {
                return Err(ERR_CONSTITUTION_MISMATCH); // AssetLedger can ONLY be associated with a single Constitution HPS
            }
        }
        if act == ACTION_SUPER {
            if pol == POLICY_HOLDER_SELF || con == [0u8; 20] {
                return Err(-12); // SUPER cannot use dynamic holder-self sentinel
            }
            has_super = true;
        }
        store_permission(&act, &con, &pol);
    }
    if !has_super || pinned_constitution == [0u8; 20] {
        return Err(-18); // ACTION_SUPER permission and single Constitution must be defined at initialization
    }

    // 2. Validate & credit initial Identity allocations via `internal_credit`.
    let mut total_supply: u64 = 0;
    let mut a_off = 0usize;
    while a_off < initial_allocs.len() {
        let mut id = [0u8; 20];
        id.copy_from_slice(&initial_allocs[a_off..a_off + 20]);
        let mut bb = [0u8; 8];
        bb.copy_from_slice(&initial_allocs[a_off + 20..a_off + 28]);
        let bal = u64::from_be_bytes(bb);
        a_off += 28;

        require_provisioned_or_valid_identity(&registry, &id)?;
        if bal > 0 {
            internal_credit(&id, bal)?;
            total_supply = total_supply.checked_add(bal).ok_or(-15)?;
        }
    }

    storage::set_address(KEY_REGISTRY, &registry);
    storage::set_address(KEY_CREATOR, &caller);
    storage::set_address(KEY_CONSTITUTION, &pinned_constitution);
    storage::set(KEY_SYMBOL, symbol);
    storage::set_u64(KEY_DECIMALS, decimals);
    storage::set_u64(KEY_SUPPLY, total_supply);
    storage::set_u64(KEY_INIT, 1);

    events::emit(&[CONSTITUTION_PINNED, addr_topic(&pinned_constitution)], &[]);
    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&total_supply.to_be_bytes());
    ev[8..16].copy_from_slice(&((initial_perms.len() / 84) as u64).to_be_bytes());
    ev[16..24].copy_from_slice(&storage::get_u64(KEY_HOLDER_COUNT).to_be_bytes());
    events::emit(
        &[
            LEDGER_INITIALIZED,
            addr_topic(&registry),
            addr_topic(&pinned_constitution),
        ],
        &ev,
    );
    Ok(())
}

/// Issue (`mint`) `amount` new units to valid Identity `toIdentity`, increasing total outstanding supply.
/// Requires a finalized, one-time-use `Authorization` object matching `ACTION_ISSUE`.
fn handle_issue(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let to_identity = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;
    if let Some(rule) = load_permission(&ACTION_ISSUE) {
        if rule.policy_id == POLICY_SHARE_ISSUANCE_AUCTION {
            // When `ACTION_ISSUE` is governed by `POLICY_SHARE_ISSUANCE_AUCTION`, share issuance
            // MUST pass through the Bids-Gated Share Issuance process (`settleIssuanceAuction`)!
            let (_px, issued_qty, _dem, _proc) =
                execute_issuance_auction_settlement(&registry, &caller, &auth_obj)?;
            ret::write_u64_word(issued_qty);
            return Ok(());
        }
    }
    if amount == 0 {
        return Err(-14);
    }

    require_valid_identity(&registry, &to_identity)?;
    let action_hash = compute_issue_hash(&to_identity, amount);
    require_and_consume_permission(&registry, &ACTION_ISSUE, None, &action_hash, &auth_obj, &caller)?;

    let new_supply = storage::get_u64(KEY_SUPPLY)
        .checked_add(amount)
        .ok_or(-15)?;
    let new_bal = internal_credit(&to_identity, amount)?;
    storage::set_u64(KEY_SUPPLY, new_supply);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&amount.to_be_bytes());
    ev[8..16].copy_from_slice(&new_supply.to_be_bytes());
    ev[16..24].copy_from_slice(&new_bal.to_be_bytes());
    events::emit(
        &[ISSUED_TOPIC, addr_topic(&to_identity), addr_topic(&auth_obj)],
        &ev,
    );
    events::emit(
        &[TRANSFER_TOPIC, addr_topic(&[0u8; 20]), addr_topic(&to_identity)],
        &amount.to_be_bytes(),
    );
    ret::write_u64_word(new_bal);
    Ok(())
}

/// Cancel (`burn`) `amount` units from valid Identity `fromIdentity`, decreasing total outstanding supply.
/// Requires a finalized, one-time-use `Authorization` object matching `ACTION_CANCEL`.
fn handle_cancel(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let from_identity = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;
    if amount == 0 {
        return Err(-14);
    }

    require_valid_identity(&registry, &from_identity)?;
    let action_hash = compute_cancel_hash(&from_identity, amount);
    require_and_consume_permission(
        &registry,
        &ACTION_CANCEL,
        Some(&from_identity),
        &action_hash,
        &auth_obj,
        &caller,
    )?;

    let cur_supply = storage::get_u64(KEY_SUPPLY);
    if cur_supply < amount {
        return Err(-16);
    }
    let new_bal = internal_debit(&from_identity, amount)?;
    let new_supply = cur_supply - amount;
    storage::set_u64(KEY_SUPPLY, new_supply);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&amount.to_be_bytes());
    ev[8..16].copy_from_slice(&new_supply.to_be_bytes());
    ev[16..24].copy_from_slice(&new_bal.to_be_bytes());
    events::emit(
        &[
            CANCELLED_TOPIC,
            addr_topic(&from_identity),
            addr_topic(&auth_obj),
        ],
        &ev,
    );
    events::emit(
        &[TRANSFER_TOPIC, addr_topic(&from_identity), addr_topic(&[0u8; 20])],
        &amount.to_be_bytes(),
    );
    ret::write_u64_word(new_bal);
    Ok(())
}

/// Move `amount` units from valid Identity `fromIdentity` to valid Identity `toIdentity`
/// via `internal_debit` + `internal_credit`, OR settle a finalized 3-step share-transfer auction
/// when `ACTION_TRANSFER` is governed by `POLICY_SHARE_TRANSFER_AUCTION` (or when `fromIdentity`
/// and `toIdentity` are zero and `amount == 0`).
/// Requires a finalized, one-time-use `Authorization` object matching `ACTION_TRANSFER`.
fn handle_transfer(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let from_identity = args.address(0).ok_or(-3)?;
    let to_identity = args.address(1).ok_or(-3)?;
    let amount = args.u64(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    let rule = load_permission(&ACTION_TRANSFER).ok_or(-12)?;
    if rule.policy_id == POLICY_SHARE_TRANSFER_AUCTION
        || (from_identity == [0u8; 20] && to_identity == [0u8; 20] && amount == 0)
    {
        execute_transfer_auction_settlement(&registry, &caller, &auth_obj)?;
        ret::write_bool(true);
        return Ok(());
    }

    if amount == 0 || from_identity == to_identity {
        return Err(-14);
    }

    require_valid_identity(&registry, &from_identity)?;
    require_valid_identity(&registry, &to_identity)?;

    let action_hash = compute_transfer_hash(&from_identity, &to_identity, amount);
    require_and_consume_permission(
        &registry,
        &ACTION_TRANSFER,
        Some(&from_identity),
        &action_hash,
        &auth_obj,
        &caller,
    )?;

    internal_debit(&from_identity, amount)?;
    internal_credit(&to_identity, amount)?;

    events::emit(
        &[
            TRANSFER_TOPIC,
            addr_topic(&from_identity),
            addr_topic(&to_identity),
        ],
        &amount.to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

/// Simple client-signed direct transfer (`toIdentity`, `amount`) for bank-account AssetLedgers
/// where `ACTION_TRANSFER` is governed by `POLICY_HOLDER_SELF`.
fn handle_transfer_direct(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let to_identity = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    if amount == 0 || caller == to_identity {
        return Err(-14);
    }

    let rule = load_permission(&ACTION_TRANSFER).ok_or(-12)?;
    if !(rule.constitution == [0u8; 20] && rule.policy_id == POLICY_HOLDER_SELF) {
        return Err(-13);
    }

    require_valid_identity(&registry, &to_identity)?;
    internal_debit(&caller, amount)?;
    internal_credit(&to_identity, amount)?;

    events::emit(
        &[TRANSFER_TOPIC, addr_topic(&caller), addr_topic(&to_identity)],
        &amount.to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

/// Clearing & escrow transfer invoked exclusively by this ledger's pinned `CorporateCharter` or
/// a sibling module authorized by that Charter (`CAP_EQUITY_SETTLEMENT` for `ShareCapital`,
/// `CAP_MERCHANT_PAYMENT` for `ProductLedger`).
fn handle_constitution_clear_transfer(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    let sender = context::msg_sender();
    let is_extra_clearer = storage::get_u64(authorized_clearer_key(&sender).as_slice()) == 1;
    let authorized = is_extra_clearer
        || (pinned_con != [0u8; 20]
            && (sender == pinned_con
                || is_authorized_charter_module(&pinned_con, &sender, &CAP_EQUITY_SETTLEMENT)
                || is_authorized_charter_module(&pinned_con, &sender, &CAP_MERCHANT_PAYMENT)));
    if !authorized {
        return Err(ERR_CONSTITUTION_MISMATCH);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-10)?;
    let from_identity = args.address(0).ok_or(-3)?;
    let to_identity = args.address(1).ok_or(-3)?;
    let amount = args.u64(2).ok_or(-3)?;
    if amount == 0 || from_identity == to_identity {
        return Err(-14);
    }

    require_valid_identity(&registry, &from_identity)?;
    require_valid_identity(&registry, &to_identity)?;

    internal_debit(&from_identity, amount)?;
    internal_credit(&to_identity, amount)?;

    events::emit(
        &[
            TRANSFER_TOPIC,
            addr_topic(&from_identity),
            addr_topic(&to_identity),
        ],
        &amount.to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

/// Mint `amount` units to `toIdentity`, invoked exclusively by an authorized `CAP_EQUITY_SETTLEMENT`
/// module (`ShareCapital`) or the pinned `CorporateCharter`.
fn handle_constitution_issue(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    let sender = context::msg_sender();
    if pinned_con == [0u8; 20]
        || (sender != pinned_con
            && !is_authorized_charter_module(&pinned_con, &sender, &CAP_EQUITY_SETTLEMENT))
    {
        return Err(ERR_CONSTITUTION_MISMATCH);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-10)?;
    let to_identity = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    if amount == 0 {
        return Err(-14);
    }

    require_valid_identity(&registry, &to_identity)?;

    let new_supply = storage::get_u64(KEY_SUPPLY)
        .checked_add(amount)
        .ok_or(-15)?;
    let new_bal = internal_credit(&to_identity, amount)?;
    storage::set_u64(KEY_SUPPLY, new_supply);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&amount.to_be_bytes());
    ev[8..16].copy_from_slice(&new_supply.to_be_bytes());
    ev[16..24].copy_from_slice(&new_bal.to_be_bytes());
    events::emit(
        &[ISSUED_TOPIC, addr_topic(&to_identity), addr_topic(&pinned_con)],
        &ev,
    );
    events::emit(
        &[TRANSFER_TOPIC, addr_topic(&[0u8; 20]), addr_topic(&to_identity)],
        &amount.to_be_bytes(),
    );
    ret::write_u64_word(new_bal);
    Ok(())
}

/// Burn `amount` units from `fromIdentity`, invoked exclusively by an authorized
/// `CAP_EQUITY_SETTLEMENT` module (`ShareCapital`) or the pinned `CorporateCharter`.
fn handle_constitution_cancel(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    let sender = context::msg_sender();
    if pinned_con == [0u8; 20]
        || (sender != pinned_con
            && !is_authorized_charter_module(&pinned_con, &sender, &CAP_EQUITY_SETTLEMENT))
    {
        return Err(ERR_CONSTITUTION_MISMATCH);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-10)?;
    let from_identity = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    if amount == 0 {
        return Err(-14);
    }

    require_valid_identity(&registry, &from_identity)?;

    let cur_supply = storage::get_u64(KEY_SUPPLY);
    if cur_supply < amount {
        return Err(-16);
    }
    let new_bal = internal_debit(&from_identity, amount)?;
    let new_supply = cur_supply - amount;
    storage::set_u64(KEY_SUPPLY, new_supply);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&amount.to_be_bytes());
    ev[8..16].copy_from_slice(&new_supply.to_be_bytes());
    ev[16..24].copy_from_slice(&new_bal.to_be_bytes());
    events::emit(
        &[
            CANCELLED_TOPIC,
            addr_topic(&from_identity),
            addr_topic(&pinned_con),
        ],
        &ev,
    );
    events::emit(
        &[TRANSFER_TOPIC, addr_topic(&from_identity), addr_topic(&[0u8; 20])],
        &amount.to_be_bytes(),
    );
    ret::write_u64_word(new_bal);
    Ok(())
}

/// Forward Share Split (`multiplier`-for-1) across ALL holders on this `AssetLedger`, invoked
/// exclusively by an authorized `CAP_EQUITY_SETTLEMENT` module (`ShareCapital`) or pinned Charter.
fn handle_charter_module_split(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    let sender = context::msg_sender();
    if pinned_con == [0u8; 20]
        || (sender != pinned_con
            && !is_authorized_charter_module(&pinned_con, &sender, &CAP_EQUITY_SETTLEMENT))
    {
        return Err(ERR_CONSTITUTION_MISMATCH);
    }
    let multiplier = args.u64(0).ok_or(-3)?;
    if multiplier < 2 || multiplier > 100 {
        return Err(-14);
    }
    let old_supply = storage::get_u64(KEY_SUPPLY);
    if old_supply == 0 {
        return Err(-16);
    }
    let new_supply = old_supply.checked_mul(multiplier).ok_or(-15)?;

    let ever_cnt = storage::get_u64(KEY_EVER_HOLDERS);
    let mut added_total = 0u64;
    let mut i = 0u64;
    while i < ever_cnt {
        if let Some(h) = storage::get_address(holder_index_key(i).as_slice()) {
            let bal = storage::get_u64(balance_key(&h).as_slice());
            if bal > 0 {
                let target_bal = bal.checked_mul(multiplier).ok_or(-15)?;
                let delta = target_bal - bal;
                if delta > 0 {
                    internal_credit(&h, delta)?;
                    added_total = added_total.checked_add(delta).ok_or(-15)?;
                }
            }
        }
        i += 1;
    }
    let computed_supply = old_supply.checked_add(added_total).ok_or(-15)?;
    let final_supply = if computed_supply == new_supply {
        new_supply
    } else {
        computed_supply
    };
    storage::set_u64(KEY_SUPPLY, final_supply);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&multiplier.to_be_bytes());
    ev[8..16].copy_from_slice(&old_supply.to_be_bytes());
    ev[16..24].copy_from_slice(&final_supply.to_be_bytes());
    events::emit(&[SHARE_SPLIT_TOPIC, addr_topic(&pinned_con)], &ev);

    ret::write_u64_word(final_supply);
    Ok(())
}

/// Reverse Share Split / Consolidation (`1`-for-`divisor`) across ALL holders on this `AssetLedger`,
/// invoked exclusively by an authorized `CAP_EQUITY_SETTLEMENT` module (`ShareCapital`) or pinned Charter.
fn handle_charter_module_reverse_split(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    let sender = context::msg_sender();
    if pinned_con == [0u8; 20]
        || (sender != pinned_con
            && !is_authorized_charter_module(&pinned_con, &sender, &CAP_EQUITY_SETTLEMENT))
    {
        return Err(ERR_CONSTITUTION_MISMATCH);
    }
    let divisor = args.u64(0).ok_or(-3)?;
    if divisor < 2 || divisor > 100 {
        return Err(-14);
    }
    let old_supply = storage::get_u64(KEY_SUPPLY);
    if old_supply < divisor {
        return Err(-16);
    }

    let ever_cnt = storage::get_u64(KEY_EVER_HOLDERS);
    let mut post_supply = 0u64;
    let mut i = 0u64;
    while i < ever_cnt {
        if let Some(h) = storage::get_address(holder_index_key(i).as_slice()) {
            let bal = storage::get_u64(balance_key(&h).as_slice());
            if bal > 0 {
                // Prevent minority squeeze-out or uncompensated fractional-share confiscation!
                if bal < divisor || bal % divisor != 0 {
                    return Err(ERR_FRACTIONAL_SHARE_WIPEOUT);
                }
                post_supply = post_supply.saturating_add(bal / divisor);
            }
        }
        i += 1;
    }
    if post_supply == 0 {
        return Err(-16); // Never allow reverse split to wipe out 100% of issued shares!
    }

    let mut removed_total = 0u64;
    i = 0;
    while i < ever_cnt {
        if let Some(h) = storage::get_address(holder_index_key(i).as_slice()) {
            let bal = storage::get_u64(balance_key(&h).as_slice());
            if bal > 0 {
                let next_bal = bal / divisor;
                let delta = bal - next_bal;
                if delta > 0 {
                    internal_debit(&h, delta)?;
                    removed_total = removed_total.saturating_add(delta);
                }
            }
        }
        i += 1;
    }
    let final_supply = old_supply.saturating_sub(removed_total);
    storage::set_u64(KEY_SUPPLY, final_supply);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&divisor.to_be_bytes());
    ev[8..16].copy_from_slice(&old_supply.to_be_bytes());
    ev[16..24].copy_from_slice(&final_supply.to_be_bytes());
    events::emit(&[SHARE_REVERSE_SPLIT_TOPIC, addr_topic(&pinned_con)], &ev);

    ret::write_u64_word(final_supply);
    Ok(())
}

/// Attach a `DexClob` matching engine HPS to this `AssetLedger` to turn it into an exchange.
/// - If no DEX is attached yet (`attachedDex() == 0x0`) and `authObj == 0x0`, any valid caller
///   Identity (or the pinned `Constitution`) can bootstrap-attach `dexHps`.
/// - Otherwise, requires and consumes a `SUPER` `Authorization` HPS (`ACTION_SUPER`) matching
///   `hashSetAttachedDex(dexHps)`.
fn handle_set_attached_dex(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let dex_hps = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if dex_hps == [0u8; 20] || dex_hps == caller {
        return Err(-14);
    }

    // Restricted corporate share ledgers (`POLICY_SHARE_TRANSFER_AUCTION`) MUST NEVER attach a DEX
    // (shares can only transfer via the 3-step ROFR call auction)!
    if let Some(tr_rule) = load_permission(&ACTION_TRANSFER) {
        if tr_rule.policy_id == POLICY_SHARE_TRANSFER_AUCTION {
            return Err(ERR_DEX_FORBIDDEN_ON_SHARES);
        }
    }

    let current_dex = storage::get_address(KEY_ATTACHED_DEX).unwrap_or([0u8; 20]);
    let creator = storage::get_address(KEY_CREATOR).unwrap_or([0u8; 20]);
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    let can_creator_bootstrap = current_dex == [0u8; 20]
        && auth_obj == [0u8; 20]
        && caller == creator
        && (storage::get_u64(KEY_SUPPLY) == 0 || query_charter_equity_module(&pinned_con) == [0u8; 20]);

    if !can_creator_bootstrap {
        let action_hash = compute_set_attached_dex_hash(&dex_hps);
        require_and_consume_permission(
            &registry,
            &ACTION_SUPER,
            None,
            &action_hash,
            &auth_obj,
            &caller,
        )?;
    }

    storage::set_address(KEY_ATTACHED_DEX, &dex_hps);
    storage::set_u64(authorized_clearer_key(&dex_hps).as_slice(), 1);
    events::emit(
        &[DEX_ATTACHED_TOPIC, addr_topic(&dex_hps), addr_topic(&caller)],
        &auth_obj,
    );
    ret::write_bool(true);
    Ok(())
}

/// Register or revoke an additional clearing subroutine (`DexClob`, `ProductLedger`, `RideExchange`,
/// `WeatherInsurance`, `BettingExchange`, `WorldCupPaperPool`, etc.) on a shared currency ledger such as `PUSD` (`PaperUSD`).
fn handle_set_authorized_clearer(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let clearer_hps = args.address(0).ok_or(-3)?;
    let allowed = args.bool(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;
    if clearer_hps == [0u8; 20] || clearer_hps == caller {
        return Err(-14);
    }

    if let Some(tr_rule) = load_permission(&ACTION_TRANSFER) {
        if tr_rule.policy_id == POLICY_SHARE_TRANSFER_AUCTION {
            return Err(ERR_DEX_FORBIDDEN_ON_SHARES);
        }
    }

    let creator = storage::get_address(KEY_CREATOR).unwrap_or([0u8; 20]);
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    let can_creator_bootstrap = auth_obj == [0u8; 20]
        && (caller == creator || caller == pinned_con)
        && (storage::get_u64(KEY_SUPPLY) == 0 || query_charter_equity_module(&pinned_con) == [0u8; 20]);

    if !can_creator_bootstrap {
        let action_hash = compute_set_attached_dex_hash(&clearer_hps);
        require_and_consume_permission(
            &registry,
            &ACTION_SUPER,
            None,
            &action_hash,
            &auth_obj,
            &caller,
        )?;
    }

    storage::set_u64(
        authorized_clearer_key(&clearer_hps).as_slice(),
        if allowed { 1 } else { 0 },
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_is_authorized_clearer(args: &CalldataReader) -> Result<(), i32> {
    let who = args.address(0).ok_or(-3)?;
    let attached_dex = storage::get_address(KEY_ATTACHED_DEX).unwrap_or([0u8; 20]);
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    let ok = who != [0u8; 20]
        && (who == attached_dex
            || who == pinned_con
            || storage::get_u64(authorized_clearer_key(&who).as_slice()) == 1);
    ret::write_bool(ok);
    Ok(())
}

/// Execute an atomic order-escrow or order-settlement transfer between two verified Identities,
/// callable exclusively by this ledger's `attachedDex()`, `associatedConstitution()`, or an `authorizedClearer`.
fn handle_dex_transfer(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let sender = context::msg_sender();
    let attached_dex = storage::get_address(KEY_ATTACHED_DEX).unwrap_or([0u8; 20]);
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    let authorized = (attached_dex != [0u8; 20] && sender == attached_dex)
        || (pinned_con != [0u8; 20] && sender == pinned_con)
        || storage::get_u64(authorized_clearer_key(&sender).as_slice()) == 1;
    if !authorized {
        return Err(ERR_DEX_NOT_ATTACHED);
    }

    let registry = storage::get_address(KEY_REGISTRY).ok_or(-10)?;
    let from_identity = args.address(0).ok_or(-3)?;
    let to_identity = args.address(1).ok_or(-3)?;
    let amount = args.u64(2).ok_or(-3)?;
    if amount == 0 || from_identity == to_identity {
        return Err(-14);
    }

    require_valid_identity(&registry, &from_identity)?;
    require_valid_identity(&registry, &to_identity)?;

    internal_debit(&from_identity, amount)?;
    internal_credit(&to_identity, amount)?;

    events::emit(
        &[
            TRANSFER_TOPIC,
            addr_topic(&from_identity),
            addr_topic(&to_identity),
        ],
        &amount.to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

/// Settle a finalized 3-step Call-Auction `Authorization` HPS (`POLICY_SHARE_TRANSFER_AUCTION`)
/// for the AssetLedger's own shares, returning `(uint64 clearingPrice, uint64 matchedQuantity,
/// uint64 crossingBuyDemand, uint64 crossingSellSupply)`.
fn handle_settle_transfer_auction(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    let (clearing_price, matched_qty, buy_demand, sell_supply) =
        execute_transfer_auction_settlement(&registry, &caller, &auth_obj)?;
    let mut out = [0u8; 128];
    out[24..32].copy_from_slice(&clearing_price.to_be_bytes());
    out[56..64].copy_from_slice(&matched_qty.to_be_bytes());
    out[88..96].copy_from_slice(&buy_demand.to_be_bytes());
    out[120..128].copy_from_slice(&sell_supply.to_be_bytes());
    ret::write(&out);
    Ok(())
}

/// Core single-price call-auction clearing and pro-rata settlement engine:
/// 1. Consumes the finalized one-time `Authorization` HPS via `verify_and_consume_auction_auth`.
/// 2. Snapshots every participating seller's pre-settlement shareholding (`balanceOf(seller)`).
/// 3. Identifies the single best clearing price `P*` that maximizes matched volume
///    `min(D(P), S(P))` across crossing orders (`buy.price >= P* >= sell.price`).
/// 4. Allocates fills across crossing buyers and sellers:
///    - If `crossing_buy_qty > crossing_sell_qty`: all crossing sell orders fill 100%, and crossing
///      buy orders are filled **pro-rata to their original buy order quantities**.
///    - If `crossing_sell_qty > crossing_buy_qty`: all crossing buy orders fill 100%, and crossing
///      sell orders are filled **pro-rata to the percentage of existing holding (`balanceOf(seller)`)
///      of that particular shareholder (NOT the sell order quantity)**.
///    - If `crossing_buy_qty == crossing_sell_qty`: all crossing buy and sell orders fill 100%.
/// 5. Executes `internal_debit` on filled sellers and `internal_credit` on filled buyers, emitting
///    per-order and summary settlement logs.
fn execute_transfer_auction_settlement(
    registry: &[u8; 20],
    caller: &[u8; 20],
    auth_obj: &[u8; 20],
) -> Result<(u64, u64, u64, u64), i32> {
    let rule = load_permission(&ACTION_TRANSFER).ok_or(-12)?;
    if !rule.configured || rule.constitution == [0u8; 20] {
        return Err(-12);
    }
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    if pinned_con != [0u8; 20] && rule.constitution != pinned_con {
        return Err(ERR_CONSTITUTION_MISMATCH);
    }

    // Enforce `ShareCapital` escrow broker exclusivity when `CorporateCharter` has an active
    // `CAP_EQUITY_SETTLEMENT` module (preventing direct `AssetLedger` settlement from bypassing seller cash disbursement)!
    let eq_mod = query_charter_equity_module(&rule.constitution);
    if eq_mod != [0u8; 20] && *caller != eq_mod {
        return Err(ERR_UNAUTHORIZED_MODULE);
    }

    // Constitutional CorporateCharter gate: rejects with `ERR_NO_BIDS_IN_STAGE (-97)` if Stage 0 had 0 bids!
    validate_charter_capital_auth(&rule.constitution, auth_obj)?;

    let book = verify_and_consume_auction_auth(
        registry,
        auth_obj,
        &rule.constitution,
        &rule.policy_id,
        caller,
    )?;

    if book.order_count == 0 {
        return Err(ERR_NO_CROSSING_ORDERS);
    }

    let mut buy_orders = [AuctionOrder::default(); MAX_AUCTION_ORDERS];
    let mut buy_count = 0usize;

    let mut sell_orders = [AuctionOrder::default(); MAX_AUCTION_ORDERS];
    let mut sell_holdings = [0u64; MAX_AUCTION_ORDERS];
    let mut sell_count = 0usize;

    // Track unique sellers' pre-settlement balances and remaining sellable balance so a seller
    // can never offer more than their actual existing holding.
    let mut unique_sellers = [[0u8; 20]; MAX_AUCTION_ORDERS];
    let mut unique_init_bal = [0u64; MAX_AUCTION_ORDERS];
    let mut unique_rem_bal = [0u64; MAX_AUCTION_ORDERS];
    let mut unique_seller_count = 0usize;

    let mut idx = 0usize;
    while idx < book.order_count {
        let ord = book.orders[idx];
        if ord.is_cancelled() {
            idx += 1;
            continue;
        }
        require_valid_identity(registry, &ord.trader)?;
        if ord.price == 0 || ord.quantity == 0 {
            return Err(-14);
        }
        if ord.is_buy() {
            buy_orders[buy_count] = ord;
            buy_count += 1;
        } else if ord.is_sell() {
            // Find or snapshot this seller's pre-settlement existing holding
            let mut s_idx = 0usize;
            while s_idx < unique_seller_count {
                if unique_sellers[s_idx] == ord.trader {
                    break;
                }
                s_idx += 1;
            }
            if s_idx == unique_seller_count {
                let bk = balance_key(&ord.trader);
                let bal = storage::get_u64(bk.as_slice());
                if bal == 0 {
                    return Err(-16);
                }
                unique_sellers[s_idx] = ord.trader;
                unique_init_bal[s_idx] = bal;
                unique_rem_bal[s_idx] = bal;
                unique_seller_count += 1;
            }
            let capped_qty = if ord.quantity <= unique_rem_bal[s_idx] {
                ord.quantity
            } else {
                unique_rem_bal[s_idx]
            };
            if capped_qty > 0 {
                unique_rem_bal[s_idx] -= capped_qty;
                let mut capped_ord = ord;
                capped_ord.quantity = capped_qty;
                sell_orders[sell_count] = capped_ord;
                sell_holdings[sell_count] = unique_init_bal[s_idx];
                sell_count += 1;
            }
        }
        idx += 1;
    }

    if buy_count == 0 || sell_count == 0 {
        return Err(ERR_NO_CROSSING_ORDERS);
    }

    // Collect sorted unique candidate prices from all buy and sell orders
    let mut candidates = [0u64; MAX_AUCTION_ORDERS];
    let mut cand_count = 0usize;
    let mut i = 0usize;
    while i < buy_count {
        let p = buy_orders[i].price;
        let mut exists = false;
        let mut k = 0usize;
        while k < cand_count {
            if candidates[k] == p {
                exists = true;
                break;
            }
            k += 1;
        }
        if !exists {
            candidates[cand_count] = p;
            cand_count += 1;
        }
        i += 1;
    }
    i = 0;
    while i < sell_count {
        let p = sell_orders[i].price;
        let mut exists = false;
        let mut k = 0usize;
        while k < cand_count {
            if candidates[k] == p {
                exists = true;
                break;
            }
            k += 1;
        }
        if !exists {
            candidates[cand_count] = p;
            cand_count += 1;
        }
        i += 1;
    }

    // Insertion-sort candidate prices ascending
    i = 1;
    while i < cand_count {
        let key = candidates[i];
        let mut j = i;
        while j > 0 && candidates[j - 1] > key {
            candidates[j] = candidates[j - 1];
            j -= 1;
        }
        candidates[j] = key;
        i += 1;
    }

    // Evaluate aggregate demand D(P), aggregate supply S(P), and matched volume V(P) = min(D(P), S(P))
    // at each candidate price P to determine the single best clearing price P*:
    // 1. Maximize matched trade volume V(P) = min(D(P), S(P)).
    // 2. Among candidate prices achieving max V(P), maximize total crossing participation D(P) + S(P)
    //    so all crossing buyers/sellers participate in pro-rata allocation.
    let mut best_vol = 0u64;
    let mut best_participation = 0u64;
    let mut best_min_price = 0u64;
    let mut best_max_price = 0u64;
    let mut best_demand = 0u64;
    let mut best_supply = 0u64;

    i = 0;
    while i < cand_count {
        let p = candidates[i];
        let mut d = 0u64;
        let mut b = 0usize;
        while b < buy_count {
            if buy_orders[b].price >= p {
                d = d.saturating_add(buy_orders[b].quantity);
            }
            b += 1;
        }
        let mut s = 0u64;
        let mut sl = 0usize;
        while sl < sell_count {
            if sell_orders[sl].price <= p {
                s = s.saturating_add(sell_orders[sl].quantity);
            }
            sl += 1;
        }
        let vol = if d < s { d } else { s };
        if vol > 0 {
            let part = d.saturating_add(s);
            if vol > best_vol || (vol == best_vol && part > best_participation) {
                best_vol = vol;
                best_participation = part;
                best_min_price = p;
                best_max_price = p;
                best_demand = d;
                best_supply = s;
            } else if vol == best_vol && part == best_participation {
                best_max_price = p;
            }
        }
        i += 1;
    }

    if best_vol == 0 {
        return Err(ERR_NO_CROSSING_ORDERS);
    }

    let clearing_price = if best_demand > best_supply {
        best_max_price
    } else if best_supply > best_demand {
        best_min_price
    } else {
        best_min_price + (best_max_price - best_min_price) / 2
    };

    // Recompute exact crossing sets at `clearing_price`
    let mut crossing_buy_qty = 0u64;
    let mut b = 0usize;
    while b < buy_count {
        if buy_orders[b].price >= clearing_price {
            crossing_buy_qty = crossing_buy_qty.saturating_add(buy_orders[b].quantity);
        }
        b += 1;
    }
    let mut crossing_sell_qty = 0u64;
    let mut sl = 0usize;
    while sl < sell_count {
        if sell_orders[sl].price <= clearing_price {
            crossing_sell_qty = crossing_sell_qty.saturating_add(sell_orders[sl].quantity);
        }
        sl += 1;
    }

    let matched_qty = if crossing_buy_qty < crossing_sell_qty {
        crossing_buy_qty
    } else {
        crossing_sell_qty
    };
    if matched_qty == 0 {
        return Err(ERR_NO_CROSSING_ORDERS);
    }

    let mut buy_fills = [0u64; MAX_AUCTION_ORDERS];
    let mut sell_fills = [0u64; MAX_AUCTION_ORDERS];

    if crossing_buy_qty > crossing_sell_qty {
        // Total buying quantity > total selling quantity:
        // 1. Fill all crossing sell orders 100%.
        sl = 0;
        while sl < sell_count {
            if sell_orders[sl].price <= clearing_price {
                sell_fills[sl] = sell_orders[sl].quantity;
            }
            sl += 1;
        }

        // 2. Aggregate crossing demand per unique buyer Identity first (eliminating single-buyer
        //    order-splitting remainder gaming!), then distribute each unique buyer's allotted shares
        //    across their crossing buy orders (highest bid price first).
        let mut uniq_buyers = [[0u8; 20]; MAX_AUCTION_ORDERS];
        let mut uniq_buy_qty = [0u64; MAX_AUCTION_ORDERS];
        let mut uniq_buy_max_px = [0u64; MAX_AUCTION_ORDERS];
        let mut uniq_buy_alloc = [0u64; MAX_AUCTION_ORDERS];
        let mut uniq_buy_cnt = 0usize;
        b = 0;
        while b < buy_count {
            if buy_orders[b].price >= clearing_price {
                let mut u = 0usize;
                while u < uniq_buy_cnt {
                    if uniq_buyers[u] == buy_orders[b].trader {
                        break;
                    }
                    u += 1;
                }
                if u == uniq_buy_cnt {
                    uniq_buyers[u] = buy_orders[b].trader;
                    uniq_buy_cnt += 1;
                }
                uniq_buy_qty[u] = uniq_buy_qty[u].saturating_add(buy_orders[b].quantity);
                if buy_orders[b].price > uniq_buy_max_px[u] {
                    uniq_buy_max_px[u] = buy_orders[b].price;
                }
            }
            b += 1;
        }

        let mut allocated = 0u64;
        let mut remainders = [0u128; MAX_AUCTION_ORDERS];
        let mut rem_used = [false; MAX_AUCTION_ORDERS];
        let den = crossing_buy_qty as u128;
        let mut u = 0usize;
        while u < uniq_buy_cnt {
            let num = (matched_qty as u128) * (uniq_buy_qty[u] as u128);
            let share = (num / den) as u64;
            uniq_buy_alloc[u] = share;
            remainders[u] = num % den;
            allocated = allocated.saturating_add(share);
            u += 1;
        }
        let mut rem_shares = matched_qty.saturating_sub(allocated);
        while rem_shares > 0 {
            let mut best_u = usize::MAX;
            u = 0;
            while u < uniq_buy_cnt {
                if !rem_used[u] && uniq_buy_alloc[u] < uniq_buy_qty[u] {
                    if best_u == usize::MAX
                        || remainders[u] > remainders[best_u]
                        || (remainders[u] == remainders[best_u]
                            && uniq_buy_max_px[u] > uniq_buy_max_px[best_u])
                    {
                        best_u = u;
                    }
                }
                u += 1;
            }
            if best_u == usize::MAX {
                break;
            }
            uniq_buy_alloc[best_u] += 1;
            rem_used[best_u] = true;
            rem_shares -= 1;
        }

        // Distribute each unique buyer's total fill across their crossing buy orders (highest bid first)
        u = 0;
        while u < uniq_buy_cnt {
            let mut rem_u = uniq_buy_alloc[u];
            while rem_u > 0 {
                let mut best_b = usize::MAX;
                b = 0;
                while b < buy_count {
                    if buy_orders[b].trader == uniq_buyers[u]
                        && buy_orders[b].price >= clearing_price
                        && buy_fills[b] < buy_orders[b].quantity
                        && (best_b == usize::MAX
                            || buy_orders[b].price > buy_orders[best_b].price)
                    {
                        best_b = b;
                    }
                    b += 1;
                }
                if best_b == usize::MAX {
                    break;
                }
                let room = buy_orders[best_b].quantity - buy_fills[best_b];
                let take = if rem_u < room { rem_u } else { room };
                buy_fills[best_b] += take;
                rem_u -= take;
            }
            u += 1;
        }
    } else if crossing_sell_qty > crossing_buy_qty {
        // Total selling quantity > total buying quantity:
        // 1. Fill all crossing buy orders 100%.
        b = 0;
        while b < buy_count {
            if buy_orders[b].price >= clearing_price {
                buy_fills[b] = buy_orders[b].quantity;
            }
            b += 1;
        }

        // 2. Water-fill pro-rata across UNIQUE sellers weighted ONCE by each shareholder's pre-round
        //    existing holding (`unique_init_bal[u]`), capped at each unique seller's crossing offered
        //    quantity (completely eliminating the K-order weight-multiplication exploit!), then
        //    distribute each seller's allotted fill across their crossing sell orders (lowest ask first).
        let mut seller_cross_qty = [0u64; MAX_AUCTION_ORDERS];
        let mut seller_target_fill = [0u64; MAX_AUCTION_ORDERS];
        let mut uncapped = [false; MAX_AUCTION_ORDERS];
        sl = 0;
        while sl < sell_count {
            if sell_orders[sl].price <= clearing_price {
                let mut u = 0usize;
                while u < unique_seller_count {
                    if unique_sellers[u] == sell_orders[sl].trader {
                        seller_cross_qty[u] =
                            seller_cross_qty[u].saturating_add(sell_orders[sl].quantity);
                        uncapped[u] = true;
                        break;
                    }
                    u += 1;
                }
            }
            sl += 1;
        }

        let mut rem_to_fill = matched_qty;
        loop {
            let mut weight_sum = 0u128;
            let mut u = 0usize;
            while u < unique_seller_count {
                if uncapped[u] {
                    weight_sum += unique_init_bal[u] as u128;
                }
                u += 1;
            }
            if weight_sum == 0 || rem_to_fill == 0 {
                break;
            }

            let mut any_capped = false;
            u = 0;
            while u < unique_seller_count {
                if uncapped[u] {
                    let provisional =
                        ((rem_to_fill as u128) * (unique_init_bal[u] as u128)) / weight_sum;
                    if provisional >= (seller_cross_qty[u] as u128) {
                        seller_target_fill[u] = seller_cross_qty[u];
                        rem_to_fill = rem_to_fill.saturating_sub(seller_cross_qty[u]);
                        uncapped[u] = false;
                        any_capped = true;
                    }
                }
                u += 1;
            }

            if !any_capped {
                let mut allocated = 0u64;
                let mut remainders = [0u128; MAX_AUCTION_ORDERS];
                let mut rem_used = [false; MAX_AUCTION_ORDERS];
                u = 0;
                while u < unique_seller_count {
                    if uncapped[u] {
                        let num = (rem_to_fill as u128) * (unique_init_bal[u] as u128);
                        let share = (num / weight_sum) as u64;
                        seller_target_fill[u] = share;
                        remainders[u] = num % weight_sum;
                        allocated = allocated.saturating_add(share);
                    }
                    u += 1;
                }
                let mut rem_shares = rem_to_fill.saturating_sub(allocated);
                while rem_shares > 0 {
                    let mut best_u = usize::MAX;
                    let mut best_rem = 0u128;
                    u = 0;
                    while u < unique_seller_count {
                        if uncapped[u]
                            && !rem_used[u]
                            && seller_target_fill[u] < seller_cross_qty[u]
                            && (best_u == usize::MAX || remainders[u] > best_rem)
                        {
                            best_u = u;
                            best_rem = remainders[u];
                        }
                        u += 1;
                    }
                    if best_u == usize::MAX {
                        break;
                    }
                    seller_target_fill[best_u] += 1;
                    rem_used[best_u] = true;
                    rem_shares -= 1;
                }
                break;
            }
        }

        // Distribute each unique seller's `seller_target_fill[u]` across their crossing sell orders (lowest ask first)
        let mut u = 0usize;
        while u < unique_seller_count {
            let mut rem_u = seller_target_fill[u];
            while rem_u > 0 {
                let mut best_sl = usize::MAX;
                sl = 0;
                while sl < sell_count {
                    if sell_orders[sl].trader == unique_sellers[u]
                        && sell_orders[sl].price <= clearing_price
                        && sell_fills[sl] < sell_orders[sl].quantity
                        && (best_sl == usize::MAX
                            || sell_orders[sl].price < sell_orders[best_sl].price)
                    {
                        best_sl = sl;
                    }
                    sl += 1;
                }
                if best_sl == usize::MAX {
                    break;
                }
                let room = sell_orders[best_sl].quantity - sell_fills[best_sl];
                let take = if rem_u < room { rem_u } else { room };
                sell_fills[best_sl] += take;
                rem_u -= take;
            }
            u += 1;
        }
    } else {
        // Exact match (`crossing_buy_qty == crossing_sell_qty`): fill all crossing orders 100%.
        b = 0;
        while b < buy_count {
            if buy_orders[b].price >= clearing_price {
                buy_fills[b] = buy_orders[b].quantity;
            }
            b += 1;
        }
        sl = 0;
        while sl < sell_count {
            if sell_orders[sl].price <= clearing_price {
                sell_fills[sl] = sell_orders[sl].quantity;
            }
            sl += 1;
        }
    }

    // Debit all filled sellers first
    let mut filled_seller_count = 0u64;
    sl = 0;
    while sl < sell_count {
        let fill = sell_fills[sl];
        if fill > 0 {
            internal_debit(&sell_orders[sl].trader, fill)?;
            filled_seller_count += 1;
            let mut log_data = [0u8; 32];
            log_data[0..8].copy_from_slice(&clearing_price.to_be_bytes());
            log_data[8..16].copy_from_slice(&sell_orders[sl].quantity.to_be_bytes());
            log_data[16..24].copy_from_slice(&sell_holdings[sl].to_be_bytes());
            log_data[24..32].copy_from_slice(&fill.to_be_bytes());
            events::emit(
                &[
                    AUCTION_SELLER_FILLED,
                    addr_topic(&sell_orders[sl].trader),
                    addr_topic(auth_obj),
                ],
                &log_data,
            );
        }
        sl += 1;
    }

    // Credit all filled buyers
    let mut filled_buyer_count = 0u64;
    b = 0;
    while b < buy_count {
        let fill = buy_fills[b];
        if fill > 0 {
            internal_credit(&buy_orders[b].trader, fill)?;
            filled_buyer_count += 1;
            let mut log_data = [0u8; 24];
            log_data[0..8].copy_from_slice(&clearing_price.to_be_bytes());
            log_data[8..16].copy_from_slice(&buy_orders[b].quantity.to_be_bytes());
            log_data[16..24].copy_from_slice(&fill.to_be_bytes());
            events::emit(
                &[
                    AUCTION_BUYER_FILLED,
                    addr_topic(&buy_orders[b].trader),
                    addr_topic(auth_obj),
                ],
                &log_data,
            );
        }
        b += 1;
    }

    // If `ShareCapital` (`caller`, authorized with `CAP_EQUITY_SETTLEMENT`) or the pinned Charter
    // escrowed buyer funds (`hasEscrowedAuction(authObj)`), disburse `clearing_price * fill` to
    // filled sellers and refund unspent escrow back to buyers!
    if rule.constitution != [0u8; 20] {
        let escrow_hps =
            if is_authorized_charter_module(&rule.constitution, caller, &CAP_EQUITY_SETTLEMENT) {
                *caller
            } else {
                rule.constitution
            };
        let q_cd = CallEncoder::<64>::new(const { selector("hasEscrowedAuction(address)") })
            .push_address(auth_obj);
        if let Ok(true) = call::static_call_bool(&escrow_hps, q_cd.as_slice()) {
            sl = 0;
            while sl < sell_count {
                let fill = sell_fills[sl];
                if fill > 0 {
                    let proceeds = clearing_price.checked_mul(fill).ok_or(-15)?;
                    let pay_cd = CallEncoder::<160>::new(const {
                        selector("disburseAuctionCash(address,address,uint64,bool)")
                    })
                    .push_address(auth_obj)
                    .push_address(&sell_orders[sl].trader)
                    .push_u64(proceeds)
                    .push_bool(true);
                    let ok = call::call_bool(&escrow_hps, pay_cd.as_slice())?;
                    if !ok {
                        return Err(-16);
                    }
                }
                sl += 1;
            }

            b = 0;
            while b < buy_count {
                let escrowed = buy_orders[b]
                    .price
                    .checked_mul(buy_orders[b].quantity)
                    .ok_or(-15)?;
                let spent = clearing_price.checked_mul(buy_fills[b]).ok_or(-15)?;
                let refund = escrowed.saturating_sub(spent);
                if refund > 0 {
                    let ref_cd = CallEncoder::<160>::new(const {
                        selector("disburseAuctionCash(address,address,uint64,bool)")
                    })
                    .push_address(auth_obj)
                    .push_address(&buy_orders[b].trader)
                    .push_u64(refund)
                    .push_bool(false);
                    let ok = call::call_bool(&escrow_hps, ref_cd.as_slice())?;
                    if !ok {
                        return Err(-16);
                    }
                }
                b += 1;
            }
        }
    }

    storage::set_u64(KEY_LAST_AUC_PRICE, clearing_price);
    storage::set_u64(KEY_LAST_AUC_QTY, matched_qty);
    storage::set_u64(KEY_LAST_AUC_BUY_DEMAND, crossing_buy_qty);
    storage::set_u64(KEY_LAST_AUC_SELL_SUPPLY, crossing_sell_qty);

    let mut summary = [0u8; 48];
    summary[0..8].copy_from_slice(&clearing_price.to_be_bytes());
    summary[8..16].copy_from_slice(&matched_qty.to_be_bytes());
    summary[16..24].copy_from_slice(&crossing_buy_qty.to_be_bytes());
    summary[24..32].copy_from_slice(&crossing_sell_qty.to_be_bytes());
    summary[32..40].copy_from_slice(&filled_buyer_count.to_be_bytes());
    summary[40..48].copy_from_slice(&filled_seller_count.to_be_bytes());
    events::emit(&[AUCTION_SETTLED_TOPIC, addr_topic(auth_obj)], &summary);

    Ok((
        clearing_price,
        matched_qty,
        crossing_buy_qty,
        crossing_sell_qty,
    ))
}

fn handle_settle_issuance_auction(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    let (clearing_price, issued_qty, total_demand, gross_proceeds) =
        execute_issuance_auction_settlement(&registry, &caller, &auth_obj)?;
    let mut out = [0u8; 128];
    out[24..32].copy_from_slice(&clearing_price.to_be_bytes());
    out[56..64].copy_from_slice(&issued_qty.to_be_bytes());
    out[88..96].copy_from_slice(&total_demand.to_be_bytes());
    out[120..128].copy_from_slice(&gross_proceeds.to_be_bytes());
    ret::write(&out);
    Ok(())
}

/// Settle a finalized Bids-Gated New Share Issuance `Authorization` (`POLICY_SHARE_ISSUANCE_AUCTION`):
/// 1. Validates via `CorporateCharter.validateCapitalProcessAuth(authObj)` that Stage 0 received `>= 1`
///    active bid before its deadline expired (`ERR_NO_BIDS_IN_STAGE = -97` otherwise).
/// 2. Consumes `authObj` via `verify_and_consume_issuance_auction_auth` -> `(book, max_new_shares, min_issue_price)`.
/// 3. Computes the single clearing issue price `P* >= min_issue_price` maximizing `issued_qty = min(D(P), max_new_shares)`
///    (and maximizing gross raised proceeds `P * issued_qty` on ties).
/// 4. Allocates newly issued shares pro-rata by bid quantity if oversubscribed, mints them via `internal_credit`,
///    sweeps `clearing_price * issued_qty` into corporate treasury (`treasuryRecipient()`), and refunds excess escrow!
fn execute_issuance_auction_settlement(
    registry: &[u8; 20],
    caller: &[u8; 20],
    auth_obj: &[u8; 20],
) -> Result<(u64, u64, u64, u64), i32> {
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    if pinned_con == [0u8; 20] {
        return Err(-12);
    }
    if let Some(rule) = load_permission(&ACTION_ISSUE) {
        if rule.constitution != [0u8; 20] && rule.constitution != pinned_con {
            return Err(ERR_CONSTITUTION_MISMATCH);
        }
    }

    let eq_mod = query_charter_equity_module(&pinned_con);
    if eq_mod != [0u8; 20] && *caller != eq_mod {
        return Err(ERR_UNAUTHORIZED_MODULE);
    }

    // Multi-step 5-Step Share Issuance MUST run through `ShareCapital.determineIssuanceAllocation`
    // (preserving 100% ROFR priority & Step 5 SHA claim) and can NEVER be settled inside `AssetLedger`!
    let ms_cd = CallEncoder::<16>::new(const { selector("isMultiStepIssuance()") });
    if matches!(call::static_call_bool(auth_obj, ms_cd.as_slice()), Ok(true)) && eq_mod != [0u8; 20] {
        return Err(ERR_WRONG_AUCTION_STEP);
    }

    // Constitutional CorporateCharter gate: rejects with `ERR_NO_BIDS_IN_STAGE (-97)` if Stage 0 failed!
    validate_charter_capital_auth(&pinned_con, auth_obj)?;

    // Check whether this Authorization is a full multi-class Equity Financing (`isEquityFinancing == 1`)
    let mut is_equity_financing = false;
    let eq_cd = CallEncoder::<16>::new(const { selector("equityFinancingTerms()") });
    if let Ok(eq_raw) = call::static_call_raw(auth_obj, eq_cd.as_slice()) {
        if eq_raw.len() >= 32 {
            let mut w_eq = [0u8; 8];
            w_eq.copy_from_slice(&eq_raw[24..32]);
            is_equity_financing = u64::from_be_bytes(w_eq) == 1;
        }
    }

    let (book, max_new_shares, min_issue_price) = verify_and_consume_issuance_auction_auth(
        registry,
        auth_obj,
        &pinned_con,
        &POLICY_SHARE_ISSUANCE_AUCTION,
        caller,
    )?;

    if book.active_step1_bid_count() == 0 || max_new_shares == 0 || min_issue_price == 0 {
        return Err(ERR_NO_BIDS_IN_STAGE);
    }

    let mut buy_orders = [AuctionOrder::default(); MAX_AUCTION_ORDERS];
    let mut buy_count = 0usize;
    let mut total_at_or_above_offer = 0u64;
    let mut total_strictly_above_offer = 0u64;
    let mut min_strictly_above_px = u64::MAX;
    let mut min_qualifying_px = u64::MAX;

    let mut idx = 0usize;
    while idx < book.order_count {
        let ord = book.orders[idx];
        if !ord.is_cancelled() && ord.is_buy() && ord.price >= min_issue_price && ord.quantity > 0 {
            require_valid_identity(registry, &ord.trader)?;
            buy_orders[buy_count] = ord;
            buy_count += 1;
            total_at_or_above_offer = total_at_or_above_offer.saturating_add(ord.quantity);
            if ord.price < min_qualifying_px {
                min_qualifying_px = ord.price;
            }
            if ord.price > min_issue_price {
                total_strictly_above_offer = total_strictly_above_offer.saturating_add(ord.quantity);
                if ord.price < min_strictly_above_px {
                    min_strictly_above_px = ord.price;
                }
            }
        }
        idx += 1;
    }
    if buy_count == 0 {
        return Err(ERR_NO_BIDS_IN_STAGE);
    }

    let (clearing_price, issued_qty, crossing_demand) = if is_equity_financing {
        // Mandatory Full-Subscription Rule: total subscribed at or above `offerPrice` MUST be >= `targetShares`!
        if total_at_or_above_offer < max_new_shares {
            return Err(ERR_NO_BIDS_IN_STAGE);
        }
        // Oversubscription Rule: if total quantity of bids strictly higher than `offerPrice` exceeds
        // `targetShares`, select the lowest bid price among those `> offerPrice` bids and pro-rata
        // across them so total issued shares NEVER breaches `targetShares`!
        if total_strictly_above_offer > max_new_shares && min_strictly_above_px < u64::MAX {
            (min_strictly_above_px, max_new_shares, total_strictly_above_offer)
        } else {
            let p_star = if min_qualifying_px < u64::MAX {
                min_qualifying_px
            } else {
                min_issue_price
            };
            (p_star, max_new_shares, total_at_or_above_offer)
        }
    } else {
        // Unique candidate prices ascending
        let mut candidates = [0u64; MAX_AUCTION_ORDERS];
        let mut cand_count = 0usize;
        let mut i = 0usize;
        while i < buy_count {
            let p = buy_orders[i].price;
            let mut exists = false;
            let mut k = 0usize;
            while k < cand_count {
                if candidates[k] == p {
                    exists = true;
                    break;
                }
                k += 1;
            }
            if !exists {
                candidates[cand_count] = p;
                cand_count += 1;
            }
            i += 1;
        }
        i = 1;
        while i < cand_count {
            let key = candidates[i];
            let mut j = i;
            while j > 0 && candidates[j - 1] > key {
                candidates[j] = candidates[j - 1];
                j -= 1;
            }
            candidates[j] = key;
            i += 1;
        }

        let mut best_vol = 0u64;
        let mut best_proceeds = 0u128;
        let mut c_px = min_issue_price;
        let mut c_dem = 0u64;
        i = 0;
        while i < cand_count {
            let p = candidates[i];
            let mut d = 0u64;
            let mut b = 0usize;
            while b < buy_count {
                if buy_orders[b].price >= p {
                    d = d.saturating_add(buy_orders[b].quantity);
                }
                b += 1;
            }
            let vol = if d < max_new_shares { d } else { max_new_shares };
            let proceeds = (p as u128) * (vol as u128);
            if vol > best_vol || (vol == best_vol && proceeds >= best_proceeds) {
                best_vol = vol;
                best_proceeds = proceeds;
                c_px = p;
                c_dem = d;
            }
            i += 1;
        }
        if best_vol == 0 {
            return Err(ERR_NO_CROSSING_ORDERS);
        }
        (c_px, best_vol, c_dem)
    };
    let mut buy_fills = [0u64; MAX_AUCTION_ORDERS];
    if crossing_demand > issued_qty {
        let denom = crossing_demand as u128;
        let mut allocated = 0u64;
        let mut remainders = [0u128; MAX_AUCTION_ORDERS];
        let mut b = 0usize;
        while b < buy_count {
            if buy_orders[b].price >= clearing_price {
                let num = (issued_qty as u128) * (buy_orders[b].quantity as u128);
                let share = (num / denom) as u64;
                buy_fills[b] = share;
                remainders[b] = num % denom;
                allocated = allocated.saturating_add(share);
            }
            b += 1;
        }
        let mut rem = issued_qty.saturating_sub(allocated);
        while rem > 0 {
            let mut best_b = usize::MAX;
            let mut best_r = 0u128;
            b = 0;
            while b < buy_count {
                if buy_orders[b].price >= clearing_price
                    && buy_fills[b] < buy_orders[b].quantity
                    && (best_b == usize::MAX || remainders[b] > best_r)
                {
                    best_b = b;
                    best_r = remainders[b];
                }
                b += 1;
            }
            if best_b == usize::MAX {
                break;
            }
            buy_fills[best_b] += 1;
            remainders[best_b] = 0;
            rem -= 1;
        }
    } else {
        let mut b = 0usize;
        while b < buy_count {
            if buy_orders[b].price >= clearing_price {
                buy_fills[b] = buy_orders[b].quantity;
            }
            b += 1;
        }
    }

    // Mint newly issued shares to winning subscribers
    let mut filled_buyer_count = 0u64;
    let mut cur_supply = storage::get_u64(KEY_SUPPLY);
    let mut b = 0usize;
    while b < buy_count {
        let fill = buy_fills[b];
        if fill > 0 {
            cur_supply = cur_supply.checked_add(fill).ok_or(-15)?;
            let new_bal = internal_credit(&buy_orders[b].trader, fill)?;
            storage::set_u64(KEY_SUPPLY, cur_supply);
            filled_buyer_count += 1;

            let mut iss_ev = [0u8; 24];
            iss_ev[0..8].copy_from_slice(&fill.to_be_bytes());
            iss_ev[8..16].copy_from_slice(&cur_supply.to_be_bytes());
            iss_ev[16..24].copy_from_slice(&new_bal.to_be_bytes());
            events::emit(
                &[
                    ISSUED_TOPIC,
                    addr_topic(&buy_orders[b].trader),
                    addr_topic(auth_obj),
                ],
                &iss_ev,
            );
            events::emit(
                &[
                    TRANSFER_TOPIC,
                    addr_topic(&[0u8; 20]),
                    addr_topic(&buy_orders[b].trader),
                ],
                &fill.to_be_bytes(),
            );

            let _ = compute_sha_doc_hash(&pinned_con);
            let mut fill_ev = [0u8; 24];
            fill_ev[0..8].copy_from_slice(&clearing_price.to_be_bytes());
            fill_ev[8..16].copy_from_slice(&buy_orders[b].quantity.to_be_bytes());
            fill_ev[16..24].copy_from_slice(&fill.to_be_bytes());
            events::emit(
                &[
                    AUCTION_BUYER_FILLED,
                    addr_topic(&buy_orders[b].trader),
                    addr_topic(auth_obj),
                ],
                &fill_ev,
            );
        }
        b += 1;
    }

    let gross_proceeds = clearing_price.checked_mul(issued_qty).ok_or(-15)?;

    // Disburse subscription proceeds to Corporate Treasury (`treasuryRecipient()`) & refund unspent escrow!
    let escrow_hps = if is_authorized_charter_module(&pinned_con, caller, &CAP_EQUITY_SETTLEMENT) {
        *caller
    } else {
        pinned_con
    };
    let q_cd =
        CallEncoder::<64>::new(const { selector("hasEscrowedAuction(address)") }).push_address(auth_obj);
    if let Ok(true) = call::static_call_bool(&escrow_hps, q_cd.as_slice()) {
        if gross_proceeds > 0 {
            let tr_cd = CallEncoder::<16>::new(const { selector("treasuryRecipient()") });
            let treasury_acct = call::static_call_raw(&escrow_hps, tr_cd.as_slice())
                .ok()
                .filter(|r| r.len() >= 32)
                .map(|r| {
                    let mut a = [0u8; 20];
                    a.copy_from_slice(&r[12..32]);
                    a
                })
                .unwrap_or([0u8; 20]);
            if treasury_acct != [0u8; 20] {
                let pay_cd = CallEncoder::<160>::new(const {
                    selector("disburseAuctionCash(address,address,uint64,bool)")
                })
                .push_address(auth_obj)
                .push_address(&treasury_acct)
                .push_u64(gross_proceeds)
                .push_bool(true);
                let ok = call::call_bool(&escrow_hps, pay_cd.as_slice())?;
                if !ok {
                    return Err(-16);
                }
            }
        }
        b = 0;
        while b < buy_count {
            let escrowed = buy_orders[b]
                .price
                .checked_mul(buy_orders[b].quantity)
                .ok_or(-15)?;
            let spent = clearing_price.checked_mul(buy_fills[b]).ok_or(-15)?;
            let refund = escrowed.saturating_sub(spent);
            if refund > 0 {
                let ref_cd = CallEncoder::<160>::new(const {
                    selector("disburseAuctionCash(address,address,uint64,bool)")
                })
                .push_address(auth_obj)
                .push_address(&buy_orders[b].trader)
                .push_u64(refund)
                .push_bool(false);
                let ok = call::call_bool(&escrow_hps, ref_cd.as_slice())?;
                if !ok {
                    return Err(-16);
                }
            }
            b += 1;
        }
    }

    storage::set_u64(KEY_LAST_AUC_PRICE, clearing_price);
    storage::set_u64(KEY_LAST_AUC_QTY, issued_qty);
    storage::set_u64(KEY_LAST_AUC_BUY_DEMAND, crossing_demand);
    storage::set_u64(KEY_LAST_AUC_SELL_SUPPLY, max_new_shares);

    let mut summary = [0u8; 48];
    summary[0..8].copy_from_slice(&clearing_price.to_be_bytes());
    summary[8..16].copy_from_slice(&issued_qty.to_be_bytes());
    summary[16..24].copy_from_slice(&crossing_demand.to_be_bytes());
    summary[24..32].copy_from_slice(&max_new_shares.to_be_bytes());
    summary[32..40].copy_from_slice(&filled_buyer_count.to_be_bytes());
    summary[40..48].copy_from_slice(&0u64.to_be_bytes());
    events::emit(&[AUCTION_SETTLED_TOPIC, addr_topic(auth_obj)], &summary);

    Ok((clearing_price, issued_qty, crossing_demand, gross_proceeds))
}

/// Authorize a settlement contract `spender` (such as `AssetPair_OTC`) to debit up to `amount`
/// from the calling valid Identity's balance. Requires a one-time `Authorization` object matching `ACTION_APPROVE`.
fn handle_approve(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let spender = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;
    if spender == [0u8; 20] {
        return Err(-14);
    }

    let action_hash = compute_approve_hash(&caller, &spender, amount);
    require_and_consume_permission(
        &registry,
        &ACTION_APPROVE,
        Some(&caller),
        &action_hash,
        &auth_obj,
        &caller,
    )?;

    let ak = allowance_key(&caller, &spender);
    storage::set_u64(ak.as_slice(), amount);

    events::emit(
        &[APPROVAL_TOPIC, addr_topic(&caller), addr_topic(&spender)],
        &amount.to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

/// Execute an allowance-backed settlement transfer (e.g., invoked atomically by `AssetPair_OTC`),
/// verifying both `fromIdentity` and `toIdentity` in `IdentityRegistry` and using `internal_debit` / `internal_credit`.
fn handle_transfer_from(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-10)?;
    let from_identity = args.address(0).ok_or(-3)?;
    let to_identity = args.address(1).ok_or(-3)?;
    let amount = args.u64(2).ok_or(-3)?;
    if amount == 0 || from_identity == to_identity {
        return Err(-14);
    }

    require_valid_identity(&registry, &from_identity)?;
    require_valid_identity(&registry, &to_identity)?;

    let spender = context::msg_sender();
    let ak = allowance_key(&from_identity, &spender);
    let allowed = storage::get_u64(ak.as_slice());
    if allowed < amount {
        return Err(-17); // insufficient allowance
    }
    storage::set_u64(ak.as_slice(), allowed - amount);

    internal_debit(&from_identity, amount)?;
    internal_credit(&to_identity, amount)?;

    events::emit(
        &[
            TRANSFER_TOPIC,
            addr_topic(&from_identity),
            addr_topic(&to_identity),
        ],
        &amount.to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

/// Update or add a permission rule for `actionKey`.
/// Enforces the Single-Constitution Restriction (`constitution` MUST match `associatedConstitution()`
/// or be `([0u8; 20], POLICY_HOLDER_SELF)`) and requires a finalized, one-time-use **`SUPER`**
/// `Authorization` HPS object fulfilling `ACTION_SUPER`.
fn handle_set_permission(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let action_key = args.bytes32(0).ok_or(-3)?;
    let constitution = args.address(1).ok_or(-3)?;
    let policy_id = args.bytes32(2).ok_or(-3)?;
    let super_auth = args.address(3).ok_or(-3)?;

    if action_key == [0u8; 32]
        || policy_id == [0u8; 32]
        || (action_key == ACTION_SUPER && (policy_id == POLICY_HOLDER_SELF || constitution == [0u8; 20]))
    {
        return Err(-12);
    }

    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    if constitution == [0u8; 20] {
        if policy_id != POLICY_HOLDER_SELF {
            return Err(ERR_CONSTITUTION_MISMATCH);
        }
    } else if pinned_con != [0u8; 20] && constitution != pinned_con {
        return Err(ERR_CONSTITUTION_MISMATCH); // AssetLedger is locked to its single Constitution HPS
    }

    let action_hash = compute_set_perm_hash(&action_key, &constitution, &policy_id);
    require_and_consume_permission(&registry, &ACTION_SUPER, None, &action_hash, &super_auth, &caller)?;

    store_permission(&action_key, &constitution, &policy_id);

    events::emit(
        &[
            PERMISSION_SET_TOPIC,
            action_key,
            addr_topic(&constitution),
            policy_id,
        ],
        &super_auth,
    );
    ret::write_bool(true);
    Ok(())
}

// ============================================================================
// Read-Only Queries & Action-Hash Helpers
// ============================================================================

fn handle_balance_of(args: &CalldataReader) -> Result<(), i32> {
    let holder = args.address(0).ok_or(-3)?;
    let bk = balance_key(&holder);
    ret::write_u64_word(storage::get_u64(bk.as_slice()));
    Ok(())
}

fn handle_allowance(args: &CalldataReader) -> Result<(), i32> {
    let owner = args.address(0).ok_or(-3)?;
    let spender = args.address(1).ok_or(-3)?;
    let ak = allowance_key(&owner, &spender);
    ret::write_u64_word(storage::get_u64(ak.as_slice()));
    Ok(())
}

fn handle_total_supply(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_SUPPLY));
    Ok(())
}

fn handle_holder_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_HOLDER_COUNT));
    Ok(())
}

fn handle_registered_holder_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_EVER_HOLDERS));
    Ok(())
}

fn handle_registered_holder_at(args: &CalldataReader) -> Result<(), i32> {
    let idx = args.u64(0).ok_or(-3)?;
    if idx >= storage::get_u64(KEY_EVER_HOLDERS) {
        return Err(-14);
    }
    let addr = storage::get_address(holder_index_key(idx).as_slice()).unwrap_or([0u8; 20]);
    ret::write_address(&addr);
    Ok(())
}

fn handle_decimals(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_DECIMALS));
    Ok(())
}

fn handle_symbol(_args: &CalldataReader) -> Result<(), i32> {
    match storage::get_ref(KEY_SYMBOL) {
        Some(sym) => ret::write_abi_bytes(sym),
        None => ret::write_abi_bytes(&[]),
    }
    Ok(())
}

fn handle_identity_registry(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_REGISTRY).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_associated_constitution(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_attached_dex(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_ATTACHED_DEX).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_get_permission(args: &CalldataReader) -> Result<(), i32> {
    let action_key = args.bytes32(0).ok_or(-3)?;
    let mut out = [0u8; 96];
    if let Some(rule) = load_permission(&action_key) {
        out[12..32].copy_from_slice(&rule.constitution);
        out[32..64].copy_from_slice(&rule.policy_id);
        out[95] = u8::from(rule.configured);
    }
    ret::write(&out);
    Ok(())
}

fn handle_last_auction_settlement(_args: &CalldataReader) -> Result<(), i32> {
    let mut out = [0u8; 128];
    out[24..32].copy_from_slice(&storage::get_u64(KEY_LAST_AUC_PRICE).to_be_bytes());
    out[56..64].copy_from_slice(&storage::get_u64(KEY_LAST_AUC_QTY).to_be_bytes());
    out[88..96].copy_from_slice(&storage::get_u64(KEY_LAST_AUC_BUY_DEMAND).to_be_bytes());
    out[120..128].copy_from_slice(&storage::get_u64(KEY_LAST_AUC_SELL_SUPPLY).to_be_bytes());
    ret::write(&out);
    Ok(())
}

fn handle_hash_issue(args: &CalldataReader) -> Result<(), i32> {
    let to = args.address(0).ok_or(-3)?;
    let amt = args.u64(1).ok_or(-3)?;
    ret::write_word(&compute_issue_hash(&to, amt));
    Ok(())
}

fn handle_hash_cancel(args: &CalldataReader) -> Result<(), i32> {
    let from = args.address(0).ok_or(-3)?;
    let amt = args.u64(1).ok_or(-3)?;
    ret::write_word(&compute_cancel_hash(&from, amt));
    Ok(())
}

fn handle_hash_transfer(args: &CalldataReader) -> Result<(), i32> {
    let from = args.address(0).ok_or(-3)?;
    let to = args.address(1).ok_or(-3)?;
    let amt = args.u64(2).ok_or(-3)?;
    ret::write_word(&compute_transfer_hash(&from, &to, amt));
    Ok(())
}

fn handle_hash_approve(args: &CalldataReader) -> Result<(), i32> {
    let owner = args.address(0).ok_or(-3)?;
    let spender = args.address(1).ok_or(-3)?;
    let amt = args.u64(2).ok_or(-3)?;
    ret::write_word(&compute_approve_hash(&owner, &spender, amt));
    Ok(())
}

fn handle_hash_set_permission(args: &CalldataReader) -> Result<(), i32> {
    let act = args.bytes32(0).ok_or(-3)?;
    let con = args.address(1).ok_or(-3)?;
    let pol = args.bytes32(2).ok_or(-3)?;
    ret::write_word(&compute_set_perm_hash(&act, &con, &pol));
    Ok(())
}

fn handle_hash_set_attached_dex(args: &CalldataReader) -> Result<(), i32> {
    let dex = args.address(0).ok_or(-3)?;
    ret::write_word(&compute_set_attached_dex_hash(&dex));
    Ok(())
}

// ============================================================================
// Shielded Batch & Note Pool (`SGD-FIAT` / Non-Share Currency Ledgers Only)
// ============================================================================

#[derive(Clone, Copy)]
struct ShieldedNoteHdr {
    spent: u8,
    audit_pk: [u8; 32],
    claim_lock: [u8; 32],
    ct_64: [u8; 64],
    batch_tag: [u8; 16],
    created_block: u64,
}

fn shielded_note_key(note_id: u64) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"shd:note:").push_u64_be(note_id)
}

fn shielded_env_key(note_id: u64) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"shd:env:").push_u64_be(note_id)
}

fn shielded_nullifier_key(nullifier: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"shd:null:").push(nullifier)
}

fn require_non_share_shielded_ledger() -> Result<[u8; 20], i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    if let Some(tr_rule) = load_permission(&ACTION_TRANSFER) {
        if tr_rule.policy_id != POLICY_HOLDER_SELF {
            return Err(ERR_SHIELDED_FORBIDDEN_ON_SHARES);
        }
    } else {
        return Err(ERR_SHIELDED_FORBIDDEN_ON_SHARES);
    }
    let pinned_con = storage::get_address(KEY_CONSTITUTION).unwrap_or([0u8; 20]);
    if pinned_con != [0u8; 20] {
        let sc_cd = CallEncoder::<64>::new(const { selector("getShareClassByLedger(address)") })
            .push_address(&context::self_address());
        if let Ok(raw) = call::static_call_raw(&pinned_con, sc_cd.as_slice()) {
            if raw.len() >= 32 && raw[31] == 1 {
                return Err(ERR_SHIELDED_FORBIDDEN_ON_SHARES);
            }
        }
    }
    storage::get_address(KEY_REGISTRY).ok_or(-10)
}

fn save_shielded_note(hdr: &ShieldedNoteHdr, envelope: &[u8]) -> Result<u64, i32> {
    if envelope.len() > MAX_NOTE_ENVELOPE_BYTES
        || hdr.audit_pk == [0u8; 32]
        || hdr.audit_pk == IDENTITY_POINT_BYTES
        || hdr.claim_lock == [0u8; 32]
        || hdr.claim_lock == IDENTITY_POINT_BYTES
    {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }
    let note_id = storage::get_u64(KEY_SHIELDED_NOTE_CNT);
    let mut raw = [0u8; FIXED_SHIELDED_NOTE_HDR];
    raw[0] = hdr.spent;
    raw[1..33].copy_from_slice(&hdr.audit_pk);
    raw[33..65].copy_from_slice(&hdr.claim_lock);
    raw[65..129].copy_from_slice(&hdr.ct_64);
    raw[129..145].copy_from_slice(&hdr.batch_tag);
    raw[145..153].copy_from_slice(&hdr.created_block.to_be_bytes());

    let nk = shielded_note_key(note_id);
    storage::set(nk.as_slice(), &raw);
    if !envelope.is_empty() {
        let ek = shielded_env_key(note_id);
        storage::set(ek.as_slice(), envelope);
    }
    storage::set_u64(KEY_SHIELDED_NOTE_CNT, note_id + 1);
    events::emit(
        &[
            SHIELDED_NOTE_MINTED,
            hdr.audit_pk,
            hdr.claim_lock,
        ],
        &note_id.to_be_bytes(),
    );
    Ok(note_id)
}

fn load_shielded_note(note_id: u64) -> Option<ShieldedNoteHdr> {
    if note_id >= storage::get_u64(KEY_SHIELDED_NOTE_CNT) {
        return None;
    }
    let nk = shielded_note_key(note_id);
    let mut raw = [0u8; FIXED_SHIELDED_NOTE_HDR];
    if storage::get_into(nk.as_slice(), &mut raw) != Some(FIXED_SHIELDED_NOTE_HDR) {
        return None;
    }
    let mut audit_pk = [0u8; 32];
    let mut claim_lock = [0u8; 32];
    let mut ct_64 = [0u8; 64];
    let mut batch_tag = [0u8; 16];
    let mut blk_b = [0u8; 8];
    audit_pk.copy_from_slice(&raw[1..33]);
    claim_lock.copy_from_slice(&raw[33..65]);
    ct_64.copy_from_slice(&raw[65..129]);
    batch_tag.copy_from_slice(&raw[129..145]);
    blk_b.copy_from_slice(&raw[145..153]);
    Some(ShieldedNoteHdr {
        spent: raw[0],
        audit_pk,
        claim_lock,
        ct_64,
        batch_tag,
        created_block: u64::from_be_bytes(blk_b),
    })
}

fn mark_shielded_note_spent(note_id: u64, hdr: &ShieldedNoteHdr) {
    let mut raw = [0u8; FIXED_SHIELDED_NOTE_HDR];
    raw[0] = 1;
    raw[1..33].copy_from_slice(&hdr.audit_pk);
    raw[33..65].copy_from_slice(&hdr.claim_lock);
    raw[65..129].copy_from_slice(&hdr.ct_64);
    raw[129..145].copy_from_slice(&hdr.batch_tag);
    raw[145..153].copy_from_slice(&hdr.created_block.to_be_bytes());
    let nk = shielded_note_key(note_id);
    storage::set(nk.as_slice(), &raw);
}

fn handle_set_hfs_registry(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let creator = storage::get_address(KEY_CREATOR).ok_or(-10)?;
    if context::msg_sender() != creator {
        return Err(-65);
    }
    let reg = args.address(0).ok_or(-3)?;
    if reg == [0u8; 20] {
        return Err(-3);
    }
    storage::set_address(KEY_HFS_REGISTRY, &reg);
    ret::write_bool(true);
    Ok(())
}

fn handle_hfs_registry(_args: &CalldataReader) -> Result<(), i32> {
    let reg = storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]);
    ret::write_address(&reg);
    Ok(())
}

fn handle_mint_shielded_note(args: &CalldataReader) -> Result<(), i32> {
    let registry = require_non_share_shielded_ledger()?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let from_id = args.address(0).ok_or(-3)?;
    let public_amount = args.u64(1).ok_or(-3)?;
    let audit_pk = args.bytes32(2).ok_or(-3)?;
    let claim_lock = args.bytes32(3).ok_or(-3)?;
    let ct_slice = args.dynamic_bytes(4).ok_or(-3)?;
    let dleq_slice = args.dynamic_bytes(5).ok_or(-3)?;
    let envelope = args.dynamic_bytes(6).ok_or(-3)?;
    let auth_obj = args.address(7).ok_or(-3)?;

    if public_amount == 0
        || ct_slice.len() != 64
        || dleq_slice.len() != 64
        || envelope.len() > MAX_NOTE_ENVELOPE_BYTES
    {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }
    let ah = compute_transfer_hash(&from_id, &context::self_address(), public_amount);
    require_and_consume_permission(
        &registry,
        &ACTION_TRANSFER,
        Some(&from_id),
        &ah,
        &auth_obj,
        &caller,
    )?;

    let mut ct_64 = [0u8; 64];
    let mut dleq_64 = [0u8; 64];
    ct_64.copy_from_slice(ct_slice);
    dleq_64.copy_from_slice(dleq_slice);

    let me = context::self_address();
    let mut mint_ctx = [0u8; 97];
    mint_ctx[0..17].copy_from_slice(b"SLX_SHD_MINT1_V1:");
    mint_ctx[17..37].copy_from_slice(&me);
    mint_ctx[37..57].copy_from_slice(&from_id);
    mint_ctx[57..65].copy_from_slice(&public_amount.to_be_bytes());
    mint_ctx[65..97].copy_from_slice(&claim_lock);

    if !verify_he_sum_equals_u64(&audit_pk, &ct_64, public_amount, &mint_ctx, &dleq_64) {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    internal_debit(&from_id, public_amount)?;
    let next_shd = storage::get_u64(KEY_SHIELDED_SUPPLY)
        .checked_add(public_amount)
        .ok_or(-15)?;
    storage::set_u64(KEY_SHIELDED_SUPPLY, next_shd);

    let mut batch_tag = [0u8; 16];
    batch_tag.copy_from_slice(&from_id[0..16]);
    let note_id = save_shielded_note(
        &ShieldedNoteHdr {
            spent: 0,
            audit_pk,
            claim_lock,
            ct_64,
            batch_tag,
            created_block: context::block_number(),
        },
        envelope,
    )?;
    ret::write_u64_word(note_id);
    Ok(())
}

fn handle_mint_shielded_batch_direct(args: &CalldataReader) -> Result<(), i32> {
    let registry = require_non_share_shielded_ledger()?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let batch_tag32 = args.bytes32(0).ok_or(-3)?;
    let total_amount = args.u64(1).ok_or(-3)?;
    let audit_pk = args.bytes32(2).ok_or(-3)?;
    let range_proofs = args.dynamic_bytes(3).ok_or(-3)?;
    let sum_dleq_slice = args.dynamic_bytes(4).ok_or(-3)?;
    let locks_and_envs = args.dynamic_bytes(5).ok_or(-3)?;

    if total_amount == 0 || sum_dleq_slice.len() != 64 || locks_and_envs.len() < 2 {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }
    require_and_consume_permission(
        &registry,
        &ACTION_TRANSFER,
        Some(&caller),
        &batch_tag32,
        &[0u8; 20],
        &caller,
    )?;

    let slot_count = u16::from_be_bytes([locks_and_envs[0], locks_and_envs[1]]) as usize;
    if slot_count == 0
        || slot_count > MAX_SHIELDED_BATCH_SLOTS
        || range_proofs.len() != slot_count * CONF_RANGE_PROOF_BYTES
    {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    let me = context::self_address();
    let mut ctx_prefix = [0u8; 89];
    ctx_prefix[0..17].copy_from_slice(b"SLX_SHD_BATCH_V1:");
    ctx_prefix[17..37].copy_from_slice(&me);
    ctx_prefix[37..57].copy_from_slice(&caller);
    ctx_prefix[57..89].copy_from_slice(&batch_tag32);

    let mut slot_cts = [[0u8; 64]; MAX_SHIELDED_BATCH_SLOTS];
    let mut c_sum = IDENTITY_CIPHERTEXT_64;
    let mut s = 0usize;
    while s < slot_count {
        let p_off = s * CONF_RANGE_PROOF_BYTES;
        let ct_i = verify_he_range_u24(
            &audit_pk,
            &ctx_prefix,
            s as u32,
            &range_proofs[p_off..p_off + CONF_RANGE_PROOF_BYTES],
        )
        .ok_or(ERR_SHIELDED_PROOF_INVALID)?;
        c_sum = he_add_ciphertexts(&c_sum, &ct_i).ok_or(ERR_SHIELDED_PROOF_INVALID)?;
        slot_cts[s] = ct_i;
        s += 1;
    }

    let mut sum_ctx = [0u8; 96];
    sum_ctx[0..16].copy_from_slice(b"SLX_SHD_BSUM_V1:");
    sum_ctx[16..36].copy_from_slice(&me);
    sum_ctx[36..56].copy_from_slice(&caller);
    sum_ctx[56..88].copy_from_slice(&batch_tag32);
    sum_ctx[88..96].copy_from_slice(&total_amount.to_be_bytes());

    let mut sum_dleq = [0u8; 64];
    sum_dleq.copy_from_slice(sum_dleq_slice);
    if !verify_he_sum_equals_u64(&audit_pk, &c_sum, total_amount, &sum_ctx, &sum_dleq) {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    internal_debit(&caller, total_amount)?;
    let next_shd = storage::get_u64(KEY_SHIELDED_SUPPLY)
        .checked_add(total_amount)
        .ok_or(-15)?;
    storage::set_u64(KEY_SHIELDED_SUPPLY, next_shd);

    let mut short_tag = [0u8; 16];
    short_tag.copy_from_slice(&batch_tag32[0..16]);
    let now = context::block_number();
    let first_note_id = storage::get_u64(KEY_SHIELDED_NOTE_CNT);

    let mut pos = 2usize;
    let mut idx = 0usize;
    while idx < slot_count {
        if pos + 34 > locks_and_envs.len() {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        let mut claim_lock = [0u8; 32];
        claim_lock.copy_from_slice(&locks_and_envs[pos..pos + 32]);
        let env_len = u16::from_be_bytes([locks_and_envs[pos + 32], locks_and_envs[pos + 33]]) as usize;
        pos += 34;
        if pos + env_len > locks_and_envs.len() {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        let env = &locks_and_envs[pos..pos + env_len];
        pos += env_len;
        save_shielded_note(
            &ShieldedNoteHdr {
                spent: 0,
                audit_pk,
                claim_lock,
                ct_64: slot_cts[idx],
                batch_tag: short_tag,
                created_block: now,
            },
            env,
        )?;
        idx += 1;
    }

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&first_note_id.to_be_bytes());
    ev[8..16].copy_from_slice(&(slot_count as u64).to_be_bytes());
    ev[16..24].copy_from_slice(&total_amount.to_be_bytes());
    events::emit(&[SHIELDED_BATCH_FUNDED, addr_topic(&caller), batch_tag32], &ev);

    ret::write_u64_word(first_note_id);
    Ok(())
}

fn handle_fund_verified_shielded_batch(args: &CalldataReader) -> Result<(), i32> {
    let registry = require_non_share_shielded_ledger()?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let batch_tag32 = args.bytes32(0).ok_or(-3)?;
    let total_amount = args.u64(1).ok_or(-3)?;
    let audit_pk = args.bytes32(2).ok_or(-3)?;
    let sum_dleq_slice = args.dynamic_bytes(3).ok_or(-3)?;
    let packed_notes = args.dynamic_bytes(4).ok_or(-3)?;
    let verifier_hfs = args.address(5).ok_or(-3)?;

    if total_amount == 0 || sum_dleq_slice.len() != 64 || packed_notes.len() < 2 {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }
    require_and_consume_permission(
        &registry,
        &ACTION_TRANSFER,
        Some(&caller),
        &batch_tag32,
        &[0u8; 20],
        &caller,
    )?;

    // Verify `verifier_hfs` is an approved `IFRS_LEDGER` subroutine (when `HfsRegistry` is pinned)
    // AND has pre-verified every slot's 24-bit non-negative range proof for this exact `notes_hash`.
    let hfs_reg = storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]);
    if hfs_reg != [0u8; 20] {
        require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_IFRS_LEDGER, &verifier_hfs)?;
    } else if context::code_hash_of(&verifier_hfs).unwrap_or([0u8; 32]) == [0u8; 32] {
        return Err(ERR_UNAUTHORIZED_MODULE);
    }
    let notes_hash = hps_sdk::crypto::keccak256_host(packed_notes);
    let check_cd = CallEncoder::<160>::new(const {
        selector("isVerifiedShieldedBatch(bytes32,address,uint64,bytes32)")
    })
    .push_bytes32(&batch_tag32)
    .push_address(&caller)
    .push_u64(total_amount)
    .push_bytes32(&notes_hash);
    if !call::static_call_bool(&verifier_hfs, check_cd.as_slice())? {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    let slot_count = u16::from_be_bytes([packed_notes[0], packed_notes[1]]) as usize;
    if slot_count == 0 || slot_count > MAX_SHIELDED_BATCH_SLOTS {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    // Independently sum all slot ciphertexts & verify DLEQ conservation on `AssetLedger` too!
    let mut pos = 2usize;
    let mut c_sum = IDENTITY_CIPHERTEXT_64;
    let mut parsed_locks = [[0u8; 32]; MAX_SHIELDED_BATCH_SLOTS];
    let mut parsed_cts = [[0u8; 64]; MAX_SHIELDED_BATCH_SLOTS];
    let mut env_ranges = [(0usize, 0usize); MAX_SHIELDED_BATCH_SLOTS];
    let mut idx = 0usize;
    while idx < slot_count {
        if pos + 98 > packed_notes.len() {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        parsed_locks[idx].copy_from_slice(&packed_notes[pos..pos + 32]);
        parsed_cts[idx].copy_from_slice(&packed_notes[pos + 32..pos + 96]);
        let env_len = u16::from_be_bytes([packed_notes[pos + 96], packed_notes[pos + 97]]) as usize;
        pos += 98;
        if pos + env_len > packed_notes.len() {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        env_ranges[idx] = (pos, pos + env_len);
        pos += env_len;
        c_sum = he_add_ciphertexts(&c_sum, &parsed_cts[idx]).ok_or(ERR_SHIELDED_PROOF_INVALID)?;
        idx += 1;
    }

    let mut sum_ctx = [0u8; 96];
    sum_ctx[0..16].copy_from_slice(b"SLX_CONF_BSUM_1:");
    sum_ctx[16..36].copy_from_slice(&verifier_hfs);
    sum_ctx[36..56].copy_from_slice(&caller);
    sum_ctx[56..88].copy_from_slice(&batch_tag32);
    sum_ctx[88..96].copy_from_slice(&total_amount.to_be_bytes());

    let mut sum_dleq = [0u8; 64];
    sum_dleq.copy_from_slice(sum_dleq_slice);
    if !verify_he_sum_equals_u64(&audit_pk, &c_sum, total_amount, &sum_ctx, &sum_dleq) {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    internal_debit(&caller, total_amount)?;
    let next_shd = storage::get_u64(KEY_SHIELDED_SUPPLY)
        .checked_add(total_amount)
        .ok_or(-15)?;
    storage::set_u64(KEY_SHIELDED_SUPPLY, next_shd);

    let mut short_tag = [0u8; 16];
    short_tag.copy_from_slice(&batch_tag32[0..16]);
    let now = context::block_number();
    let first_note_id = storage::get_u64(KEY_SHIELDED_NOTE_CNT);

    idx = 0;
    while idx < slot_count {
        let (es, ee) = env_ranges[idx];
        save_shielded_note(
            &ShieldedNoteHdr {
                spent: 0,
                audit_pk,
                claim_lock: parsed_locks[idx],
                ct_64: parsed_cts[idx],
                batch_tag: short_tag,
                created_block: now,
            },
            &packed_notes[es..ee],
        )?;
        idx += 1;
    }

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&first_note_id.to_be_bytes());
    ev[8..16].copy_from_slice(&(slot_count as u64).to_be_bytes());
    ev[16..24].copy_from_slice(&total_amount.to_be_bytes());
    events::emit(&[SHIELDED_BATCH_FUNDED, addr_topic(&caller), batch_tag32], &ev);

    ret::write_u64_word(first_note_id);
    Ok(())
}

fn handle_spend_or_redeem_shielded_note(args: &CalldataReader) -> Result<(), i32> {
    let registry = require_non_share_shielded_ledger()?;

    let note_id = args.u64(0).ok_or(-3)?;
    let nullifier = args.bytes32(1).ok_or(-3)?;
    let public_redeem_amt = args.u64(2).ok_or(-3)?;
    let public_recipient = args.address(3).ok_or(-3)?;
    let change_lock = args.bytes32(4).ok_or(-3)?;
    let pay_lock = args.bytes32(5).ok_or(-3)?;
    let range_proofs = args.dynamic_bytes(6).ok_or(-3)?;
    let sig_and_cons = args.dynamic_bytes(7).ok_or(-3)?;
    let envelopes_blob = args.dynamic_bytes(8).ok_or(-3)?;

    if nullifier == [0u8; 32] || sig_and_cons.len() != 128 {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }
    let nul_k = shielded_nullifier_key(&nullifier);
    if storage::get_u64(nul_k.as_slice()) != 0 {
        return Err(ERR_SHIELDED_NULLIFIER_USED);
    }
    let hdr = load_shielded_note(note_id).ok_or(ERR_SHIELDED_NOTE_NOT_FOUND_OR_SPENT)?;
    if hdr.spent != 0 {
        return Err(ERR_SHIELDED_NOTE_NOT_FOUND_OR_SPENT);
    }

    if public_redeem_amt > 0 {
        require_valid_identity(&registry, &public_recipient)?;
    } else if public_recipient != [0u8; 20] {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    let me = context::self_address();
    let mut spend_ctx = [0u8; 169];
    spend_ctx[0..17].copy_from_slice(b"SLX_SHD_SPEND_V1:");
    spend_ctx[17..37].copy_from_slice(&me);
    spend_ctx[37..45].copy_from_slice(&note_id.to_be_bytes());
    spend_ctx[45..77].copy_from_slice(&nullifier);
    spend_ctx[77..85].copy_from_slice(&public_redeem_amt.to_be_bytes());
    spend_ctx[85..105].copy_from_slice(&public_recipient);
    spend_ctx[105..137].copy_from_slice(&change_lock);
    spend_ctx[137..169].copy_from_slice(&pay_lock);

    let mut spend_sig = [0u8; 64];
    let mut cons_dleq = [0u8; 64];
    spend_sig.copy_from_slice(&sig_and_cons[0..64]);
    cons_dleq.copy_from_slice(&sig_and_cons[64..128]);

    if !verify_ed25519_schnorr(&ED25519_BASEPOINT_BYTES, &hdr.claim_lock, &spend_ctx, &spend_sig) {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    let has_change = change_lock != [0u8; 32];
    let has_pay = pay_lock != [0u8; 32];
    if has_pay && (!has_change || public_redeem_amt != 0) {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    let mut split_prefix = [0u8; 77];
    split_prefix[0..17].copy_from_slice(b"SLX_SHD_SPLIT_V1:");
    split_prefix[17..37].copy_from_slice(&me);
    split_prefix[37..45].copy_from_slice(&note_id.to_be_bytes());
    split_prefix[45..77].copy_from_slice(&nullifier);

    let (opt_pay_ct, opt_change_ct, c_rem) = if !has_change && !has_pay {
        if !range_proofs.is_empty() || public_redeem_amt == 0 {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        (None, None, hdr.ct_64)
    } else if has_change && !has_pay {
        if range_proofs.len() != CONF_RANGE_PROOF_BYTES {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        let ch_ct = verify_he_range_u24(&hdr.audit_pk, &split_prefix, 1, range_proofs)
            .ok_or(ERR_SHIELDED_PROOF_INVALID)?;
        let rem = he_sub_ciphertexts(&hdr.ct_64, &ch_ct).ok_or(ERR_SHIELDED_PROOF_INVALID)?;
        (None, Some(ch_ct), rem)
    } else {
        if range_proofs.len() != 2 * CONF_RANGE_PROOF_BYTES {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        let pay_ct = verify_he_range_u24(
            &hdr.audit_pk,
            &split_prefix,
            0,
            &range_proofs[0..CONF_RANGE_PROOF_BYTES],
        )
        .ok_or(ERR_SHIELDED_PROOF_INVALID)?;
        let ch_ct = verify_he_range_u24(
            &hdr.audit_pk,
            &split_prefix,
            1,
            &range_proofs[CONF_RANGE_PROOF_BYTES..2 * CONF_RANGE_PROOF_BYTES],
        )
        .ok_or(ERR_SHIELDED_PROOF_INVALID)?;
        let sum_out = he_add_ciphertexts(&pay_ct, &ch_ct).ok_or(ERR_SHIELDED_PROOF_INVALID)?;
        let rem = he_sub_ciphertexts(&hdr.ct_64, &sum_out).ok_or(ERR_SHIELDED_PROOF_INVALID)?;
        (Some(pay_ct), Some(ch_ct), rem)
    };

    let mut cons_ctx = [0u8; 85];
    cons_ctx[0..16].copy_from_slice(b"SLX_SHD_CONS_V1:");
    cons_ctx[16..36].copy_from_slice(&me);
    cons_ctx[36..44].copy_from_slice(&note_id.to_be_bytes());
    cons_ctx[44..76].copy_from_slice(&nullifier);
    cons_ctx[76..84].copy_from_slice(&public_redeem_amt.to_be_bytes());
    cons_ctx[84] = if has_pay { 2 } else if has_change { 1 } else { 0 };

    if !verify_he_sum_equals_u64(&hdr.audit_pk, &c_rem, public_redeem_amt, &cons_ctx, &cons_dleq) {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    // Parse optional `[changeEnvLen: u16 BE][changeEnv][payEnvLen: u16 BE][payEnv]`
    let (change_env, pay_env): (&[u8], &[u8]) = if envelopes_blob.is_empty() {
        (&[], &[])
    } else {
        if envelopes_blob.len() < 4 {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        let clen = u16::from_be_bytes([envelopes_blob[0], envelopes_blob[1]]) as usize;
        if 2 + clen + 2 > envelopes_blob.len() {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        let ce = &envelopes_blob[2..2 + clen];
        let p_off = 2 + clen;
        let plen = u16::from_be_bytes([envelopes_blob[p_off], envelopes_blob[p_off + 1]]) as usize;
        if p_off + 2 + plen > envelopes_blob.len() {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        (ce, &envelopes_blob[p_off + 2..p_off + 2 + plen])
    };

    // State transition: mark old note spent + record nullifier + update shielded pool & mint outputs!
    mark_shielded_note_spent(note_id, &hdr);
    storage::set_u64(nul_k.as_slice(), 1);

    if public_redeem_amt > 0 {
        let cur_shd = storage::get_u64(KEY_SHIELDED_SUPPLY);
        if cur_shd < public_redeem_amt {
            return Err(-16);
        }
        storage::set_u64(KEY_SHIELDED_SUPPLY, cur_shd - public_redeem_amt);
        internal_credit(&public_recipient, public_redeem_amt)?;
    }

    let now = context::block_number();
    let mut first_new = u64::MAX;
    if let Some(pay_ct) = opt_pay_ct {
        let pid = save_shielded_note(
            &ShieldedNoteHdr {
                spent: 0,
                audit_pk: hdr.audit_pk,
                claim_lock: pay_lock,
                ct_64: pay_ct,
                batch_tag: hdr.batch_tag,
                created_block: now,
            },
            pay_env,
        )?;
        first_new = pid;
    }
    if let Some(ch_ct) = opt_change_ct {
        let cid = save_shielded_note(
            &ShieldedNoteHdr {
                spent: 0,
                audit_pk: hdr.audit_pk,
                claim_lock: change_lock,
                ct_64: ch_ct,
                batch_tag: hdr.batch_tag,
                created_block: now,
            },
            change_env,
        )?;
        if first_new == u64::MAX {
            first_new = cid;
        }
    }

    events::emit(
        &[SHIELDED_NOTE_SPENT, nullifier],
        &public_redeem_amt.to_be_bytes(),
    );
    ret::write_u64_word(first_new);
    Ok(())
}

fn handle_sweep_shielded_notes(args: &CalldataReader) -> Result<(), i32> {
    let registry = require_non_share_shielded_ledger()?;
    let note_ids_raw = args.dynamic_bytes(0).ok_or(-3)?;
    let total_sweep_amt = args.u64(1).ok_or(-3)?;
    let recipient_id = args.address(2).ok_or(-3)?;
    let audit_pk = args.bytes32(3).ok_or(-3)?;
    let sigs_and_sum = args.dynamic_bytes(4).ok_or(-3)?;

    if total_sweep_amt == 0 || note_ids_raw.is_empty() || note_ids_raw.len() % 8 != 0 {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }
    let count = note_ids_raw.len() / 8;
    if count > MAX_SHIELDED_BATCH_SLOTS || sigs_and_sum.len() != count * 64 + 64 {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }
    require_valid_identity(&registry, &recipient_id)?;

    let me = context::self_address();
    let mut note_ids = [0u64; MAX_SHIELDED_BATCH_SLOTS];
    let mut hdrs = [ShieldedNoteHdr {
        spent: 1,
        audit_pk: [0u8; 32],
        claim_lock: [0u8; 32],
        ct_64: [0u8; 64],
        batch_tag: [0u8; 16],
        created_block: 0,
    }; MAX_SHIELDED_BATCH_SLOTS];
    let mut c_sum = IDENTITY_CIPHERTEXT_64;

    let mut i = 0usize;
    while i < count {
        let mut id_b = [0u8; 8];
        id_b.copy_from_slice(&note_ids_raw[i * 8..(i + 1) * 8]);
        let nid = u64::from_be_bytes(id_b);
        let mut prev = 0usize;
        while prev < i {
            if note_ids[prev] == nid {
                return Err(ERR_SHIELDED_PROOF_INVALID); // Duplicate note ID!
            }
            prev += 1;
        }
        let h = load_shielded_note(nid).ok_or(ERR_SHIELDED_NOTE_NOT_FOUND_OR_SPENT)?;
        if h.spent != 0 || h.audit_pk != audit_pk {
            return Err(ERR_SHIELDED_NOTE_NOT_FOUND_OR_SPENT);
        }

        let mut sp_ctx = [0u8; 72];
        sp_ctx[0..16].copy_from_slice(b"SLX_SHD_SWSP_V1:");
        sp_ctx[16..36].copy_from_slice(&me);
        sp_ctx[36..44].copy_from_slice(&nid.to_be_bytes());
        sp_ctx[44..52].copy_from_slice(&total_sweep_amt.to_be_bytes());
        sp_ctx[52..72].copy_from_slice(&recipient_id);

        let mut sig = [0u8; 64];
        sig.copy_from_slice(&sigs_and_sum[i * 64..(i + 1) * 64]);
        if !verify_ed25519_schnorr(&ED25519_BASEPOINT_BYTES, &h.claim_lock, &sp_ctx, &sig) {
            return Err(ERR_SHIELDED_PROOF_INVALID);
        }
        c_sum = he_add_ciphertexts(&c_sum, &h.ct_64).ok_or(ERR_SHIELDED_PROOF_INVALID)?;
        note_ids[i] = nid;
        hdrs[i] = h;
        i += 1;
    }

    let notes_hash = hps_sdk::crypto::keccak256_host(note_ids_raw);
    let mut sum_ctx = [0u8; 97];
    sum_ctx[0..17].copy_from_slice(b"SLX_SHD_SWSUM_V1:");
    sum_ctx[17..37].copy_from_slice(&me);
    sum_ctx[37..57].copy_from_slice(&recipient_id);
    sum_ctx[57..65].copy_from_slice(&total_sweep_amt.to_be_bytes());
    sum_ctx[65..97].copy_from_slice(&notes_hash);

    let mut sum_dleq = [0u8; 64];
    sum_dleq.copy_from_slice(&sigs_and_sum[count * 64..count * 64 + 64]);
    if !verify_he_sum_equals_u64(&audit_pk, &c_sum, total_sweep_amt, &sum_ctx, &sum_dleq) {
        return Err(ERR_SHIELDED_PROOF_INVALID);
    }

    let cur_shd = storage::get_u64(KEY_SHIELDED_SUPPLY);
    if cur_shd < total_sweep_amt {
        return Err(-16);
    }
    storage::set_u64(KEY_SHIELDED_SUPPLY, cur_shd - total_sweep_amt);

    i = 0;
    while i < count {
        mark_shielded_note_spent(note_ids[i], &hdrs[i]);
        i += 1;
    }
    internal_credit(&recipient_id, total_sweep_amt)?;

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&(count as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&total_sweep_amt.to_be_bytes());
    events::emit(&[SHIELDED_SWEEP_TOPIC, addr_topic(&recipient_id)], &ev);

    ret::write_u64_word(total_sweep_amt);
    Ok(())
}

fn handle_shielded_pool_supply(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_SHIELDED_SUPPLY));
    Ok(())
}

fn handle_shielded_note_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_SHIELDED_NOTE_CNT));
    Ok(())
}

fn handle_is_nullifier_used(args: &CalldataReader) -> Result<(), i32> {
    let nul = args.bytes32(0).ok_or(-3)?;
    let nk = shielded_nullifier_key(&nul);
    ret::write_bool(storage::get_u64(nk.as_slice()) != 0);
    Ok(())
}

fn pack_shielded_note_record(note_id: u64, out: &mut [u8]) -> Option<usize> {
    let hdr = load_shielded_note(note_id)?;
    let mut env_buf = [0u8; MAX_NOTE_ENVELOPE_BYTES];
    let ek = shielded_env_key(note_id);
    let env_len = storage::get_into(ek.as_slice(), &mut env_buf).unwrap_or(0);
    let need = FIXED_SHIELDED_NOTE_HDR + 2 + env_len;
    if out.len() < need {
        return None;
    }
    out[0] = hdr.spent;
    out[1..33].copy_from_slice(&hdr.audit_pk);
    out[33..65].copy_from_slice(&hdr.claim_lock);
    out[65..129].copy_from_slice(&hdr.ct_64);
    out[129..145].copy_from_slice(&hdr.batch_tag);
    out[145..153].copy_from_slice(&hdr.created_block.to_be_bytes());
    out[153..155].copy_from_slice(&(env_len as u16).to_be_bytes());
    if env_len > 0 {
        out[155..155 + env_len].copy_from_slice(&env_buf[..env_len]);
    }
    Some(need)
}

fn handle_get_shielded_note(args: &CalldataReader) -> Result<(), i32> {
    let note_id = args.u64(0).ok_or(-3)?;
    let mut buf = [0u8; FIXED_SHIELDED_NOTE_HDR + 2 + MAX_NOTE_ENVELOPE_BYTES];
    let n = pack_shielded_note_record(note_id, &mut buf).ok_or(ERR_SHIELDED_NOTE_NOT_FOUND_OR_SPENT)?;
    ret::write(&buf[..n]);
    Ok(())
}

fn handle_get_shielded_notes_slice(args: &CalldataReader) -> Result<(), i32> {
    let offset = args.u64(0).ok_or(-3)?;
    let limit = args.u64(1).ok_or(-3)?.min(24);
    let total = storage::get_u64(KEY_SHIELDED_NOTE_CNT);
    let end = offset.saturating_add(limit).min(total);

    const SLICE_CAP: usize = 16 + 24 * (10 + FIXED_SHIELDED_NOTE_HDR + 2 + MAX_NOTE_ENVELOPE_BYTES);
    let mut out = [0u8; SLICE_CAP];
    out[0..8].copy_from_slice(&total.to_be_bytes());
    let mut pos = 16usize;
    let mut returned = 0u64;
    let mut cur = offset;
    while cur < end {
        let mut item = [0u8; FIXED_SHIELDED_NOTE_HDR + 2 + MAX_NOTE_ENVELOPE_BYTES];
        if let Some(n) = pack_shielded_note_record(cur, &mut item) {
            if pos + 10 + n <= SLICE_CAP {
                out[pos..pos + 8].copy_from_slice(&cur.to_be_bytes());
                out[pos + 8..pos + 10].copy_from_slice(&(n as u16).to_be_bytes());
                out[pos + 10..pos + 10 + n].copy_from_slice(&item[..n]);
                pos += 10 + n;
                returned += 1;
            }
        }
        cur += 1;
    }
    out[8..16].copy_from_slice(&returned.to_be_bytes());
    ret::write(&out[..pos]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::call::CallEncoder;
    use hps_sdk::governance::ERR_INVALID_IDENTITY;
    use hps_sdk::{mock, selector};

    mod sim_suite {
        use hps_sdk::abi::CalldataReader;
        use hps_sdk::{context, ret, selector, storage};

        pub fn reg_dispatch(raw: &[u8]) -> i32 {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("isValidIdentity(address)") } {
                let id = args.address(0).unwrap();
                ret::write_bool(id != [0u8; 20] && id[0] != 0xEE);
                return 0;
            }
            if sel == const { selector("isValidAuthorizationHps(address)") } {
                let au = args.address(0).unwrap();
                let expected = hps_sdk::mock::dispatch_code_hash(auth_dispatch);
                ret::write_bool(context::code_hash_of(&au) == Some(expected));
                return 0;
            }
            -2
        }

        pub fn auth_dispatch(raw: &[u8]) -> i32 {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("arm(address,address,bytes32,bytes32)") } {
                storage::set_address(b"target", &args.address(0).unwrap());
                storage::set_address(b"con", &args.address(1).unwrap());
                storage::set(b"pol", &args.bytes32(2).unwrap());
                storage::set(b"hash", &args.bytes32(3).unwrap());
                storage::set_u64(b"used", 0);
                return 0;
            }
            if sel == const { selector("consume(address,bytes32,bytes32,address)") } {
                if storage::get_u64(b"used") != 0 {
                    return -68;
                }
                if context::msg_sender() != storage::get_address(b"target").unwrap() {
                    return -65;
                }
                if args.address(0).unwrap() != storage::get_address(b"con").unwrap() {
                    return -66;
                }
                if args.bytes32(1).unwrap() != storage::get_bytes32(b"pol").unwrap() {
                    return -66;
                }
                if args.bytes32(2).unwrap() != storage::get_bytes32(b"hash").unwrap() {
                    return -67;
                }
                storage::set_u64(b"used", 1);
                ret::write_bool(true);
                return 0;
            }
            -2
        }
    }

    fn encode_ledger_init(
        reg: [u8; 20],
        sym: &[u8],
        decimals: u64,
        allocs: &[([u8; 20], u64)],
        perms: &[([u8; 32], [u8; 20], [u8; 32])],
    ) -> Vec<u8> {
        let mut alloc_bytes = Vec::new();
        for (id, bal) in allocs {
            alloc_bytes.extend_from_slice(id);
            alloc_bytes.extend_from_slice(&bal.to_be_bytes());
        }
        let mut perm_bytes = Vec::new();
        for (act, con, pol) in perms {
            perm_bytes.extend_from_slice(act);
            perm_bytes.extend_from_slice(con);
            perm_bytes.extend_from_slice(pol);
        }

        // Head = 5 words (160 bytes = 0xA0)
        let mut cd = Vec::new();
        cd.extend_from_slice(&const { selector("initialize(address,string,uint64,bytes,bytes)") });

        let pad_len = |n: usize| n + (32 - n % 32) % 32;
        let sym_off = 160u64;
        let alloc_off = sym_off + 32 + (pad_len(sym.len()) as u64);
        let perm_off = alloc_off + 32 + (pad_len(alloc_bytes.len()) as u64);

        let push_u64_w = |v: &mut Vec<u8>, n: u64| {
            let mut w = [0u8; 32];
            w[24..32].copy_from_slice(&n.to_be_bytes());
            v.extend_from_slice(&w);
        };
        let push_dyn = |v: &mut Vec<u8>, b: &[u8]| {
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
            v.extend_from_slice(&lw);
            v.extend_from_slice(b);
            v.resize(v.len() + (32 - b.len() % 32) % 32, 0);
        };

        let mut rw = [0u8; 32];
        rw[12..32].copy_from_slice(&reg);
        cd.extend_from_slice(&rw);
        push_u64_w(&mut cd, sym_off);
        push_u64_w(&mut cd, decimals);
        push_u64_w(&mut cd, alloc_off);
        push_u64_w(&mut cd, perm_off);

        push_dyn(&mut cd, sym);
        push_dyn(&mut cd, &alloc_bytes);
        push_dyn(&mut cd, &perm_bytes);
        cd
    }

    #[test]
    fn genesis_issue_cancel_transfer_and_super_permission_rotation() {
        mock::reset();
        let reg = [0x10; 20];
        let con = [0x20; 20];
        let con_v2 = [0x21; 20];
        let ledger = [0x30; 20];

        let treasury_id = [0xA1; 20];
        let alice_id = [0xA2; 20];
        let bob_id = [0xA3; 20];
        let unverified = [0xEE; 20];

        let auth_issue = [0xC1; 20];
        let auth_transfer = [0xC2; 20];
        let auth_cancel = [0xC3; 20];
        let auth_super = [0xC4; 20];
        let auth_issue_v2 = [0xC5; 20];

        mock::register_hps(reg, sim_suite::reg_dispatch);
        mock::register_hps(ledger, dispatch_calldata);
        for a in [auth_issue, auth_transfer, auth_cancel, auth_super, auth_issue_v2] {
            mock::register_hps(a, sim_suite::auth_dispatch);
        }

        let init_cd = encode_ledger_init(
            reg,
            b"BOND26",
            2,
            &[(treasury_id, 1_000), (alice_id, 250)],
            &[
                (ACTION_SUPER, con, ACTION_SUPER),
                (ACTION_ISSUE, con, ACTION_ISSUE),
                (ACTION_CANCEL, con, ACTION_CANCEL),
                (ACTION_TRANSFER, [0u8; 20], POLICY_HOLDER_SELF),
                (ACTION_APPROVE, [0u8; 20], POLICY_HOLDER_SELF),
            ],
        );
        mock::transact_as(treasury_id, ledger, &init_cd).unwrap();

        let bal_of = |who: [u8; 20]| -> u64 {
            let out = mock::transact_as(
                treasury_id,
                ledger,
                CallEncoder::<64>::new(const { selector("balanceOf(address)") })
                    .push_address(&who)
                    .as_slice(),
            )
            .unwrap();
            u64::from_be_bytes(out[24..32].try_into().unwrap())
        };
        let supply = || -> u64 {
            let out = mock::transact_as(
                treasury_id,
                ledger,
                CallEncoder::<16>::new(const { selector("totalOutstanding()") }).as_slice(),
            )
            .unwrap();
            u64::from_be_bytes(out[24..32].try_into().unwrap())
        };

        assert_eq!(bal_of(treasury_id), 1_000);
        assert_eq!(bal_of(alice_id), 250);
        assert_eq!(supply(), 1_250);

        // 1. Issue 500 to Bob using one-time Constitution-backed auth_issue
        let h_iss: [u8; 32] = mock::transact_as(
            treasury_id,
            ledger,
            CallEncoder::<96>::new(const { selector("hashIssue(address,uint64)") })
                .push_address(&bob_id)
                .push_u64(500)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            treasury_id,
            auth_issue,
            CallEncoder::<160>::new(const { selector("arm(address,address,bytes32,bytes32)") })
                .push_address(&ledger)
                .push_address(&con)
                .push_bytes32(&ACTION_ISSUE)
                .push_bytes32(&h_iss)
                .as_slice(),
        )
        .unwrap();

        let iss_cd = CallEncoder::<128>::new(const { selector("issue(address,uint64,address)") })
            .push_address(&bob_id)
            .push_u64(500)
            .push_address(&auth_issue);
        // Unverified caller is rejected before consuming auth_issue!
        assert_eq!(
            mock::transact_as(unverified, ledger, iss_cd.as_slice()),
            Err(ERR_INVALID_IDENTITY)
        );
        mock::transact_as(treasury_id, ledger, iss_cd.as_slice()).unwrap();
        assert_eq!(bal_of(bob_id), 500);
        assert_eq!(supply(), 1_750);
        // One-time replay of auth_issue MUST fail!
        assert_eq!(
            mock::transact_as(treasury_id, ledger, iss_cd.as_slice()),
            Err(-68)
        );

        // 2. Transfer 100 from Alice -> Bob via Alice's one-time POLICY_HOLDER_SELF auth_transfer
        let h_tf: [u8; 32] = mock::transact_as(
            alice_id,
            ledger,
            CallEncoder::<128>::new(const { selector("hashTransfer(address,address,uint64)") })
                .push_address(&alice_id)
                .push_address(&bob_id)
                .push_u64(100)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            alice_id,
            auth_transfer,
            CallEncoder::<160>::new(const { selector("arm(address,address,bytes32,bytes32)") })
                .push_address(&ledger)
                .push_address(&[0u8; 20])
                .push_bytes32(&oracle_policy_id(&alice_id))
                .push_bytes32(&h_tf)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            alice_id,
            ledger,
            CallEncoder::<160>::new(const { selector("transfer(address,address,uint64,address)") })
                .push_address(&alice_id)
                .push_address(&bob_id)
                .push_u64(100)
                .push_address(&auth_transfer)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(bal_of(alice_id), 150);
        assert_eq!(bal_of(bob_id), 600);
        assert_eq!(supply(), 1_750);

        // 3. Cancel 200 from Treasury using one-time auth_cancel
        let h_can: [u8; 32] = mock::transact_as(
            treasury_id,
            ledger,
            CallEncoder::<96>::new(const { selector("hashCancel(address,uint64)") })
                .push_address(&treasury_id)
                .push_u64(200)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            treasury_id,
            auth_cancel,
            CallEncoder::<160>::new(const { selector("arm(address,address,bytes32,bytes32)") })
                .push_address(&ledger)
                .push_address(&con)
                .push_bytes32(&ACTION_CANCEL)
                .push_bytes32(&h_can)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            treasury_id,
            ledger,
            CallEncoder::<128>::new(const { selector("cancel(address,uint64,address)") })
                .push_address(&treasury_id)
                .push_u64(200)
                .push_address(&auth_cancel)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(bal_of(treasury_id), 800);
        assert_eq!(supply(), 1_550);

        // 4. Single-Constitution Restriction: attempting to associate a second Constitution (`con_v2 != con`)
        // in `setPermission` MUST be rejected with ERR_CONSTITUTION_MISMATCH (-19)!
        let new_pol = [0x99; 32];
        assert_eq!(
            mock::transact_as(
                treasury_id,
                ledger,
                CallEncoder::<160>::new(const { selector("setPermission(bytes32,address,bytes32,address)") })
                    .push_bytes32(&ACTION_ISSUE)
                    .push_address(&con_v2)
                    .push_bytes32(&new_pol)
                    .push_address(&auth_super)
                    .as_slice(),
            ),
            Err(ERR_CONSTITUTION_MISMATCH)
        );

        // Rotate ACTION_ISSUE permission to `new_pol` within the single pinned `con` using a SUPER authorization object!
        let h_perm: [u8; 32] = mock::transact_as(
            treasury_id,
            ledger,
            CallEncoder::<128>::new(const { selector("hashSetPermission(bytes32,address,bytes32)") })
                .push_bytes32(&ACTION_ISSUE)
                .push_address(&con)
                .push_bytes32(&new_pol)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            treasury_id,
            auth_super,
            CallEncoder::<160>::new(const { selector("arm(address,address,bytes32,bytes32)") })
                .push_address(&ledger)
                .push_address(&con)
                .push_bytes32(&ACTION_SUPER)
                .push_bytes32(&h_perm)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            treasury_id,
            ledger,
            CallEncoder::<160>::new(const { selector("setPermission(bytes32,address,bytes32,address)") })
                .push_bytes32(&ACTION_ISSUE)
                .push_address(&con)
                .push_bytes32(&new_pol)
                .push_address(&auth_super)
                .as_slice(),
        )
        .unwrap();

        // Old `ACTION_ISSUE` policy ID is now rejected; `(con, new_pol)` succeeds!
        let h_iss2: [u8; 32] = mock::transact_as(
            treasury_id,
            ledger,
            CallEncoder::<96>::new(const { selector("hashIssue(address,uint64)") })
                .push_address(&alice_id)
                .push_u64(50)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            treasury_id,
            auth_issue_v2,
            CallEncoder::<160>::new(const { selector("arm(address,address,bytes32,bytes32)") })
                .push_address(&ledger)
                .push_address(&con)
                .push_bytes32(&new_pol)
                .push_bytes32(&h_iss2)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            treasury_id,
            ledger,
            CallEncoder::<128>::new(const { selector("issue(address,uint64,address)") })
                .push_address(&alice_id)
                .push_u64(50)
                .push_address(&auth_issue_v2)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(bal_of(alice_id), 200);
        assert_eq!(supply(), 1_600);
    }

    #[test]
    fn superlexicon_singapore_pte_ltd_private_equity_cap_table_and_governance() {
        use hps_sdk::governance::{
            PolicySpec, StageSpec, POLICY_BOARD_RESOLUTION, POLICY_SHAREHOLDER_SUPERMAJORITY,
            POLICY_SUPER_GOVERNANCE,
        };

        // Full in-memory Constitution + Authorization FSM dispatchers so the 49-shareholder
        // Superlexicon Pte. Ltd. lifecycle, positive & negative tests, and event logs run in <50ms.
        mod pe_sim {
            use super::*;
            use hps_sdk::abi::CalldataReader;
            use hps_sdk::governance::{
                oracle_policy_id, PolicySpec, StageSpec, ERR_INVALID_IDENTITY,
                MAX_ENCODED_POLICY_BYTES,
            };
            use hps_sdk::storage::KeyBuilder;
            use hps_sdk::{call, context, events, ret, selector, storage};

            const STATE_UNINITIALIZED: u64 = 0;
            const STATE_IN_PROGRESS: u64 = 1;
            const STATE_FINALIZED: u64 = 2;
            const STATE_CONSUMED: u64 = 3;
            const STATE_EXPIRED: u64 = 4;

            const ERR_AUTH_NOT_FINALIZED: i32 = -62;
            const ERR_AUTH_EXPIRED: i32 = -63;
            const ERR_AUTH_TARGET_MISMATCH: i32 = -65;
            const ERR_AUTH_POLICY_MISMATCH: i32 = -66;
            const ERR_AUTH_ACTION_MISMATCH: i32 = -67;
            const ERR_AUTH_ALREADY_CONSUMED: i32 = -68;
            const ERR_NOT_STAGE_MEMBER: i32 = -70;

            pub fn con_dispatch(raw: &[u8]) -> i32 {
                let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("setPolicyRaw(address,bytes32,bytes)") } {
                    let target = args.address(0).unwrap();
                    let pol = args.bytes32(1).unwrap();
                    let spec_bytes = args.dynamic_bytes(2).unwrap();
                    let pk = KeyBuilder::<64>::new().push(b"pol:").push(&target).push(&pol);
                    storage::set(pk.as_slice(), spec_bytes);
                    return 0;
                }
                if sel == const { selector("getPolicyRaw(address,bytes32)") } {
                    let target = args.address(0).unwrap();
                    let pol = args.bytes32(1).unwrap();
                    let pk = KeyBuilder::<64>::new().push(b"pol:").push(&target).push(&pol);
                    let mut buf = [0u8; MAX_ENCODED_POLICY_BYTES];
                    if let Some(n) = storage::get_into(pk.as_slice(), &mut buf) {
                        ret::write_abi_bytes(&buf[..n]);
                        return 0;
                    }
                    let gpk = KeyBuilder::<64>::new().push(b"pol:").push(&[0u8; 20]).push(&pol);
                    if let Some(n) = storage::get_into(gpk.as_slice(), &mut buf) {
                        ret::write_abi_bytes(&buf[..n]);
                        return 0;
                    }
                    return -62;
                }
                -2
            }

            pub fn fsm_auth_dispatch(raw: &[u8]) -> i32 {
                let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("initialize(address,address,address,bytes32,bytes32)") } {
                    if storage::get_u64(b"state") != STATE_UNINITIALIZED {
                        return -60; // cannot overwrite an initialized Authorization HPS
                    }
                    let reg = args.address(0).unwrap();
                    let con = args.address(1).unwrap();
                    let target = args.address(2).unwrap();
                    let pol = args.bytes32(3).unwrap();
                    let act_hash = args.bytes32(4).unwrap();
                    let caller = context::msg_sender();
                    let valid = call::call_bool(
                        &reg,
                        CallEncoder::<64>::new(const { selector("isValidIdentity(address)") })
                            .push_address(&caller)
                            .as_slice(),
                    )
                    .unwrap_or(false);
                    if !valid {
                        return ERR_INVALID_IDENTITY;
                    }

                    let mut spec_buf = [0u8; MAX_ENCODED_POLICY_BYTES];
                    let spec = if con == [0u8; 20] {
                        if pol != oracle_policy_id(&caller) {
                            return ERR_AUTH_POLICY_MISMATCH;
                        }
                        PolicySpec::new(100)
                            .add_stage(StageSpec::new(1, 100).add_member(caller, 1).unwrap())
                            .unwrap()
                    } else {
                        let get_cd = CallEncoder::<96>::new(const { selector("getPolicyRaw(address,bytes32)") })
                            .push_address(&target)
                            .push_bytes32(&pol);
                        let ret_slice = call::call_raw(&con, get_cd.as_slice()).unwrap();
                        let len = u64::from_be_bytes(ret_slice[56..64].try_into().unwrap()) as usize;
                        assert!(64 + len <= ret_slice.len());
                        PolicySpec::decode(&ret_slice[64..64 + len]).unwrap()
                    };
                    let slen = spec.encode(&mut spec_buf).unwrap();
                    storage::set(b"spec", &spec_buf[..slen]);
                    storage::set_address(b"reg", &reg);
                    storage::set_address(b"con", &con);
                    storage::set_address(b"target", &target);
                    storage::set(b"pol", &pol);
                    storage::set(b"hash", &act_hash);
                    storage::set_u64(b"state", STATE_IN_PROGRESS);
                    storage::set_u64(b"cur_stage", 0);
                    let now = context::block_number();
                    storage::set_u64(b"stage_start", now);
                    storage::set_u64(b"overall_dl", now + spec.overall_expiry_blocks);
                    return 0;
                }
                if sel == const { selector("approve(uint64)") } {
                    let expected_stage = args.u64(0).unwrap();
                    let reg = storage::get_address(b"reg").unwrap();
                    let caller = context::msg_sender();
                    let valid = call::call_bool(
                        &reg,
                        CallEncoder::<64>::new(const { selector("isValidIdentity(address)") })
                            .push_address(&caller)
                            .as_slice(),
                    )
                    .unwrap_or(false);
                    if !valid {
                        return ERR_INVALID_IDENTITY;
                    }
                    if storage::get_u64(b"state") != STATE_IN_PROGRESS {
                        return -61;
                    }
                    let mut sbuf = [0u8; MAX_ENCODED_POLICY_BYTES];
                    let slen = storage::get_into(b"spec", &mut sbuf).unwrap();
                    let spec = PolicySpec::decode(&sbuf[..slen]).unwrap();
                    let cur = storage::get_u64(b"cur_stage") as usize;
                    if cur >= spec.stage_count || (cur as u64) != expected_stage {
                        return -61;
                    }
                    let now = context::block_number();
                    let st_dl = storage::get_u64(b"stage_start") + spec.stages[cur].expiry_blocks;
                    if now > storage::get_u64(b"overall_dl") || now > st_dl {
                        storage::set_u64(b"state", STATE_EXPIRED);
                        return ERR_AUTH_EXPIRED;
                    }
                    let Some(weight) = spec.stages[cur].member_weight(&caller) else {
                        return ERR_NOT_STAGE_MEMBER;
                    };
                    let sig_k = KeyBuilder::<48>::new()
                        .push(b"sig:")
                        .push_u64_be(cur as u64)
                        .push(&caller);
                    if storage::get_u64(sig_k.as_slice()) != 0 {
                        return -69; // ERR_ALREADY_SIGNED
                    }
                    storage::set_u64(sig_k.as_slice(), 1);
                    let wk = KeyBuilder::<24>::new().push(b"wt:").push_u64_be(cur as u64);
                    let accum = storage::get_u64(wk.as_slice()) + weight;
                    storage::set_u64(wk.as_slice(), accum);
                    if accum >= spec.stages[cur].required_weight {
                        storage::set_u64(b"cur_stage", (cur + 1) as u64);
                        storage::set_u64(b"stage_start", now);
                    }
                    ret::write_u64_word(accum);
                    return 0;
                }
                if sel == const { selector("finalize()") } {
                    let st = storage::get_u64(b"state");
                    if st == STATE_FINALIZED {
                        ret::write_bool(true);
                        return 0;
                    }
                    if st != STATE_IN_PROGRESS {
                        return ERR_AUTH_NOT_FINALIZED;
                    }
                    let mut sbuf = [0u8; MAX_ENCODED_POLICY_BYTES];
                    let slen = storage::get_into(b"spec", &mut sbuf).unwrap();
                    let spec = PolicySpec::decode(&sbuf[..slen]).unwrap();
                    if (storage::get_u64(b"cur_stage") as usize) < spec.stage_count {
                        return ERR_AUTH_NOT_FINALIZED;
                    }
                    if context::block_number() > storage::get_u64(b"overall_dl") {
                        storage::set_u64(b"state", STATE_EXPIRED);
                        return ERR_AUTH_EXPIRED;
                    }
                    storage::set_u64(b"state", STATE_FINALIZED);
                    ret::write_bool(true);
                    return 0;
                }
                if sel == const { selector("consume(address,bytes32,bytes32,address)") } {
                    let st = storage::get_u64(b"state");
                    if st == STATE_CONSUMED {
                        return ERR_AUTH_ALREADY_CONSUMED;
                    }
                    if st == STATE_EXPIRED || context::block_number() > storage::get_u64(b"overall_dl") {
                        storage::set_u64(b"state", STATE_EXPIRED);
                        return ERR_AUTH_EXPIRED;
                    }
                    if st != STATE_FINALIZED {
                        return ERR_AUTH_NOT_FINALIZED;
                    }
                    if context::msg_sender() != storage::get_address(b"target").unwrap() {
                        return ERR_AUTH_TARGET_MISMATCH;
                    }
                    if args.address(0).unwrap() != storage::get_address(b"con").unwrap()
                        || args.bytes32(1).unwrap() != storage::get_bytes32(b"pol").unwrap()
                    {
                        return ERR_AUTH_POLICY_MISMATCH;
                    }
                    if args.bytes32(2).unwrap() != storage::get_bytes32(b"hash").unwrap() {
                        return ERR_AUTH_ACTION_MISMATCH;
                    }
                    storage::set_u64(b"state", STATE_CONSUMED);
                    events::emit(&[event_topic("AuthorizationConsumed(address,address,bytes32)")], &[]);
                    ret::write_bool(true);
                    return 0;
                }
                if sel == const { selector("state()") } {
                    ret::write_u64_word(storage::get_u64(b"state"));
                    return 0;
                }
                -2
            }

            pub fn pe_reg_dispatch(raw: &[u8]) -> i32 {
                let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("isValidIdentity(address)") } {
                    let id = args.address(0).unwrap();
                    ret::write_bool(id != [0u8; 20] && id[0] != 0xEE);
                    return 0;
                }
                if sel == const { selector("isValidAuthorizationHps(address)") } {
                    let au = args.address(0).unwrap();
                    let expected = hps_sdk::mock::dispatch_code_hash(fsm_auth_dispatch);
                    ret::write_bool(context::code_hash_of(&au) == Some(expected));
                    return 0;
                }
                -2
            }

            pub fn cloned_auth_dispatch(raw: &[u8]) -> i32 {
                let _ = raw;
                ret::write_bool(true);
                0
            }
        }

        mock::reset();
        mock::set_block_number(1_000);

        let reg = [0x10; 20];
        let slx_con = [0x20; 20];
        let rogue_con = [0x21; 20];
        let slx_ledger = [0x30; 20];
        let ext_treasury_ledger = [0x31; 20];

        // 2 Directors of Superlexicon Pte. Ltd.:
        // Director 1 & Founding Shareholder #1: Manogaran Thanabalan (50,000 shares)
        let manogaran_id = [0xA1; 20];
        // Director 2: Evelyn Tan Wei Ling (non-shareholder independent director)
        let evelyn_director_id = [0xA2; 20];
        // Corporate Identity of Superlexicon Pte. Ltd. (owner of assets in `ext_treasury_ledger`)
        let superlexicon_company_id = [0xA0; 20];

        // 49 Shareholders in total:
        // Shareholder #1 = Manogaran Thanabalan (50,000 shares)
        // Shareholders #2..#49 = 48 minority shareholders holding the remaining 50,000 shares:
        //   - 16 shareholders (#2..#17) hold 1,250 shares each = 20,000 shares
        //   - 16 shareholders (#18..#33) hold 1,000 shares each = 16,000 shares
        //   - 16 shareholders (#34..#49) hold 875 shares each   = 14,000 shares
        //   Total across 48 other shareholders = 20,000 + 16,000 + 14,000 = 50,000 shares!
        //   Grand total across all 49 shareholders = 100,000 shares (1:1 voting rights).
        let mut cap_table: Vec<([u8; 20], u64)> = Vec::with_capacity(49);
        cap_table.push((manogaran_id, 50_000));
        for idx in 0..48usize {
            let mut sh_id = [0xB0; 20];
            sh_id[19] = (idx + 2) as u8;
            let shares = if idx < 16 {
                1_250u64
            } else if idx < 32 {
                1_000u64
            } else {
                875u64
            };
            cap_table.push((sh_id, shares));
        }
        assert_eq!(cap_table.len(), 49);
        let total_genesis_shares: u64 = cap_table.iter().map(|(_, s)| *s).sum();
        assert_eq!(total_genesis_shares, 100_000);

        mock::register_hps(reg, pe_sim::pe_reg_dispatch);
        mock::register_hps(slx_con, pe_sim::con_dispatch);
        mock::register_hps(rogue_con, pe_sim::con_dispatch);
        mock::register_hps(slx_ledger, dispatch_calldata);
        mock::register_hps(ext_treasury_ledger, dispatch_calldata);

        // Build the Singapore Pte. Ltd. Constitution policies:
        // 1. Shareholder Super-Majority Policy (>= 75% of 100,000 = 75,000 votes, 1:1 voting weight)
        let mut sh_stage = StageSpec::new(75_000, 50);
        for (sh_id, shares) in &cap_table {
            sh_stage = sh_stage.add_member(*sh_id, *shares).unwrap();
        }
        let sh_supermajority_spec = PolicySpec::new(100).add_stage(sh_stage).unwrap();
        let mut sh_spec_bytes = [0u8; 2048];
        let sh_spec_len = sh_supermajority_spec.encode(&mut sh_spec_bytes).unwrap();

        // 2. Board of Directors Resolution Policy (both Directors: Manogaran + Evelyn Tan, weight 1 each, required = 2)
        let board_stage = StageSpec::new(2, 50)
            .add_member(manogaran_id, 1)
            .unwrap()
            .add_member(evelyn_director_id, 1)
            .unwrap();
        let board_spec = PolicySpec::new(100).add_stage(board_stage).unwrap();
        let mut board_spec_bytes = [0u8; 512];
        let board_spec_len = board_spec.encode(&mut board_spec_bytes).unwrap();

        let store_con_policy = |target: [u8; 20], pol: [u8; 32], raw_spec: &[u8]| {
            let mut cd = Vec::new();
            cd.extend_from_slice(&const { selector("setPolicyRaw(address,bytes32,bytes)") });
            let mut tw = [0u8; 32];
            tw[12..32].copy_from_slice(&target);
            cd.extend_from_slice(&tw);
            cd.extend_from_slice(&pol);
            let mut off = [0u8; 32];
            off[31] = 0x60;
            cd.extend_from_slice(&off);
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(raw_spec.len() as u64).to_be_bytes());
            cd.extend_from_slice(&lw);
            cd.extend_from_slice(raw_spec);
            cd.resize(cd.len() + (32 - raw_spec.len() % 32) % 32, 0);
            mock::transact_as(manogaran_id, slx_con, &cd).unwrap();
        };
        store_con_policy([0u8; 20], POLICY_SUPER_GOVERNANCE, &sh_spec_bytes[..sh_spec_len]);
        store_con_policy(slx_ledger, POLICY_SHAREHOLDER_SUPERMAJORITY, &sh_spec_bytes[..sh_spec_len]);
        store_con_policy([0u8; 20], POLICY_BOARD_RESOLUTION, &board_spec_bytes[..board_spec_len]);

        // Negative Test N1: Attempting to initialize `slx_ledger` with two different Constitutions MUST revert (-19)!
        let bad_init_cd = encode_ledger_init(
            reg,
            b"SLX-COMMON",
            0,
            &cap_table,
            &[
                (ACTION_SUPER, slx_con, POLICY_SUPER_GOVERNANCE),
                (ACTION_ISSUE, rogue_con, POLICY_SHAREHOLDER_SUPERMAJORITY),
            ],
        );
        assert_eq!(
            mock::transact_as(manogaran_id, slx_ledger, &bad_init_cd),
            Err(ERR_CONSTITUTION_MISMATCH)
        );

        // Positive Test P1: Initialize `slx_ledger` with the 49-shareholder cap table (100,000 shares)
        // pinned exclusively to `slx_con`.
        let init_cd = encode_ledger_init(
            reg,
            b"SLX-COMMON",
            0,
            &cap_table,
            &[
                (ACTION_SUPER, slx_con, POLICY_SUPER_GOVERNANCE),
                (ACTION_ISSUE, slx_con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_CANCEL, slx_con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_TRANSFER, [0u8; 20], POLICY_HOLDER_SELF),
                (ACTION_APPROVE, [0u8; 20], POLICY_HOLDER_SELF),
            ],
        );
        mock::transact_as(manogaran_id, slx_ledger, &init_cd).unwrap();

        // Verify `ConstitutionPinned` and `LedgerInitialized` events were emitted!
        let evs = mock::events();
        assert!(evs.iter().any(|e| e.address == slx_ledger && e.topics[0] == CONSTITUTION_PINNED));
        assert!(evs.iter().any(|e| e.address == slx_ledger && e.topics[0] == LEDGER_INITIALIZED));

        // Verify associatedConstitution() == slx_con, holderCount() == 49, totalOutstanding() == 100,000,
        // and Manogaran's balance == 50,000 (50.00%).
        let assoc_con_out = mock::transact_as(
            manogaran_id,
            slx_ledger,
            CallEncoder::<16>::new(const { selector("associatedConstitution()") }).as_slice(),
        )
        .unwrap();
        assert_eq!(&assoc_con_out[12..32], &slx_con);

        let hc_out = mock::transact_as(
            manogaran_id,
            slx_ledger,
            CallEncoder::<16>::new(const { selector("holderCount()") }).as_slice(),
        )
        .unwrap();
        assert_eq!(u64::from_be_bytes(hc_out[24..32].try_into().unwrap()), 49);

        let bal_of = |ledger: [u8; 20], who: [u8; 20]| -> u64 {
            let out = mock::transact_as(
                manogaran_id,
                ledger,
                CallEncoder::<64>::new(const { selector("balanceOf(address)") })
                    .push_address(&who)
                    .as_slice(),
            )
            .unwrap();
            u64::from_be_bytes(out[24..32].try_into().unwrap())
        };
        let supply_of = |ledger: [u8; 20]| -> u64 {
            let out = mock::transact_as(
                manogaran_id,
                ledger,
                CallEncoder::<16>::new(const { selector("totalOutstanding()") }).as_slice(),
            )
            .unwrap();
            u64::from_be_bytes(out[24..32].try_into().unwrap())
        };
        assert_eq!(bal_of(slx_ledger, manogaran_id), 50_000);
        assert_eq!(supply_of(slx_ledger), 100_000);

        // Compute actionHash for issuing 100,000 new shares to Manogaran Thanabalan
        // (increasing his balance from 50,000 -> 150,000 out of 200,000 total = 75.00% super-majority!)
        let issue_amount = 100_000u64;
        let h_issue_mano: [u8; 32] = mock::transact_as(
            manogaran_id,
            slx_ledger,
            CallEncoder::<96>::new(const { selector("hashIssue(address,uint64)") })
                .push_address(&manogaran_id)
                .push_u64(issue_amount)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();

        // Deploy `auth_issue_mano` Authorization HPS and initialize it from `slx_con`
        let auth_issue_mano = [0xD1; 20];
        mock::register_hps(auth_issue_mano, pe_sim::fsm_auth_dispatch);
        let init_auth_cd =
            CallEncoder::<192>::new(const { selector("initialize(address,address,address,bytes32,bytes32)") })
                .push_address(&reg)
                .push_address(&slx_con)
                .push_address(&slx_ledger)
                .push_bytes32(&POLICY_SHAREHOLDER_SUPERMAJORITY)
                .push_bytes32(&h_issue_mano);
        mock::transact_as(manogaran_id, auth_issue_mano, init_auth_cd.as_slice()).unwrap();

        // Negative Test N2: Attempting to overwrite/re-initialize `auth_issue_mano` MUST revert (-60)!
        assert_eq!(
            mock::transact_as(manogaran_id, auth_issue_mano, init_auth_cd.as_slice()),
            Err(-60)
        );

        // Manogaran votes first with his 50,000 shares (50.00% < 75.00% super-majority threshold of 75,000)
        let approve_st0 = CallEncoder::<64>::new(const { selector("approve(uint64)") }).push_u64(0);
        let w1 = mock::transact_as(manogaran_id, auth_issue_mano, approve_st0.as_slice()).unwrap();
        assert_eq!(u64::from_be_bytes(w1[24..32].try_into().unwrap()), 50_000);

        // Negative Test N3: Duplicate vote by Manogaran to inflate weight MUST revert (-69)!
        assert_eq!(
            mock::transact_as(manogaran_id, auth_issue_mano, approve_st0.as_slice()),
            Err(-69)
        );

        // Negative Test N4: Attempting `finalize()` with only 50,000 / 75,000 votes MUST revert (-62)!
        assert_eq!(
            mock::transact_as(
                manogaran_id,
                auth_issue_mano,
                CallEncoder::<16>::new(const { selector("finalize()") }).as_slice(),
            ),
            Err(-62)
        );

        // Negative Test N5: Passing an unfinalized `auth_issue_mano` to `slx_ledger.issue` MUST revert (-62)!
        let issue_cd = CallEncoder::<128>::new(const { selector("issue(address,uint64,address)") })
            .push_address(&manogaran_id)
            .push_u64(issue_amount)
            .push_address(&auth_issue_mano);
        assert_eq!(
            mock::transact_as(manogaran_id, slx_ledger, issue_cd.as_slice()),
            Err(-62)
        );

        // Negative Test N6: Passing an arbitrary finalized Authorization (e.g. a 2-of-2 Board Resolution
        // instead of Shareholder Super-Majority, or wrong action hash, or unapproved clone) MUST revert!
        let auth_board_wrong_pol = [0xD2; 20];
        mock::register_hps(auth_board_wrong_pol, pe_sim::fsm_auth_dispatch);
        mock::transact_as(
            manogaran_id,
            auth_board_wrong_pol,
            CallEncoder::<192>::new(const { selector("initialize(address,address,address,bytes32,bytes32)") })
                .push_address(&reg)
                .push_address(&slx_con)
                .push_address(&slx_ledger)
                .push_bytes32(&POLICY_BOARD_RESOLUTION)
                .push_bytes32(&h_issue_mano)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(manogaran_id, auth_board_wrong_pol, approve_st0.as_slice()).unwrap();
        mock::transact_as(evelyn_director_id, auth_board_wrong_pol, approve_st0.as_slice()).unwrap();
        mock::transact_as(
            manogaran_id,
            auth_board_wrong_pol,
            CallEncoder::<16>::new(const { selector("finalize()") }).as_slice(),
        )
        .unwrap();
        assert_eq!(
            mock::transact_as(
                manogaran_id,
                slx_ledger,
                CallEncoder::<128>::new(const { selector("issue(address,uint64,address)") })
                    .push_address(&manogaran_id)
                    .push_u64(issue_amount)
                    .push_address(&auth_board_wrong_pol)
                    .as_slice(),
            ),
            Err(-66) // ERR_AUTH_POLICY_MISMATCH: Board resolution cannot authorize Share Issuance!
        );

        // Negative Test N7: Passing a maliciously cloned Authorization HPS with unapproved bytecode hash MUST revert (-73)!
        let auth_malicious_clone = [0xD3; 20];
        mock::register_hps(auth_malicious_clone, pe_sim::cloned_auth_dispatch);
        assert_eq!(
            mock::transact_as(
                manogaran_id,
                slx_ledger,
                CallEncoder::<128>::new(const { selector("issue(address,uint64,address)") })
                    .push_address(&manogaran_id)
                    .push_u64(issue_amount)
                    .push_address(&auth_malicious_clone)
                    .as_slice(),
            ),
            Err(hps_sdk::governance::ERR_UNAPPROVED_CODE_HASH)
        );

        // Now accumulate >= 25,000 more shareholder votes from Shareholders #2..#22
        // (16 * 1,250 + 5 * 1,000 = 20,000 + 5,000 = 25,000 votes)
        // so cumulative weight reaches exactly 75,000 (75.00% Super-Majority)!
        let mut running_weight = 50_000u64;
        for (sh_id, sh_votes) in cap_table.iter().skip(1).take(21) {
            let out = mock::transact_as(*sh_id, auth_issue_mano, approve_st0.as_slice()).unwrap();
            running_weight += *sh_votes;
            assert_eq!(u64::from_be_bytes(out[24..32].try_into().unwrap()), running_weight);
        }
        assert_eq!(running_weight, 75_000);

        // Negative Test N8: Even after 75,000 votes are accumulated, passing `auth_issue_mano` BEFORE
        // calling `finalize()` MUST still revert (-62)!
        assert_eq!(
            mock::transact_as(manogaran_id, slx_ledger, issue_cd.as_slice()),
            Err(-62)
        );

        // Positive Test P2: Finalize `auth_issue_mano` and invoke `slx_ledger.issue(manogaran_id, 100_000, auth_issue_mano)`
        mock::transact_as(
            manogaran_id,
            auth_issue_mano,
            CallEncoder::<16>::new(const { selector("finalize()") }).as_slice(),
        )
        .unwrap();
        mock::transact_as(manogaran_id, slx_ledger, issue_cd.as_slice()).unwrap();

        // Verify Manogaran Thanabalan now owns 150,000 / 200,000 shares = 75.00% Super-Majority!
        assert_eq!(bal_of(slx_ledger, manogaran_id), 150_000);
        assert_eq!(supply_of(slx_ledger), 200_000);
        assert_eq!(bal_of(slx_ledger, manogaran_id) * 100 / supply_of(slx_ledger), 75);

        // Verify `Issued` event was emitted with `to = manogaran_id`, `auth = auth_issue_mano`,
        // `amount = 100,000`, `new_balance = 150,000`, `new_supply = 200,000`.
        let issued_ev = mock::events()
            .into_iter()
            .find(|e| e.address == slx_ledger && e.topics[0] == ISSUED_TOPIC)
            .expect("Issued event must be emitted");
        assert_eq!(&issued_ev.topics[1][12..32], &manogaran_id);
        assert_eq!(&issued_ev.topics[2][12..32], &auth_issue_mano);
        assert_eq!(u64::from_be_bytes(issued_ev.data[0..8].try_into().unwrap()), 100_000);
        assert_eq!(u64::from_be_bytes(issued_ev.data[8..16].try_into().unwrap()), 200_000);
        assert_eq!(u64::from_be_bytes(issued_ev.data[16..24].try_into().unwrap()), 150_000);

        // Negative Test N9: Re-passing the already-consumed `auth_issue_mano` for a duplicate `issue` call MUST revert (-68)!
        assert_eq!(
            mock::transact_as(manogaran_id, slx_ledger, issue_cd.as_slice()),
            Err(-68)
        );
        assert_eq!(bal_of(slx_ledger, manogaran_id), 150_000);
        assert_eq!(supply_of(slx_ledger), 200_000);

        // Positive Test P3: Board of Directors Resolution (Manogaran + Evelyn Tan, 2-of-2 Directors)
        // authorizing a `transfer` in another AssetLedger (`ext_treasury_ledger`) where Superlexicon's
        // corporate identity (`superlexicon_company_id`) is the owner of the assets!
        let ext_init_cd = encode_ledger_init(
            reg,
            b"USD-TREASURY",
            2,
            &[(superlexicon_company_id, 250_000)],
            &[
                (ACTION_SUPER, slx_con, POLICY_SUPER_GOVERNANCE),
                (ACTION_ISSUE, slx_con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_CANCEL, slx_con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_TRANSFER, slx_con, POLICY_BOARD_RESOLUTION),
                (ACTION_APPROVE, slx_con, POLICY_BOARD_RESOLUTION),
            ],
        );
        mock::transact_as(superlexicon_company_id, ext_treasury_ledger, &ext_init_cd).unwrap();
        assert_eq!(bal_of(ext_treasury_ledger, superlexicon_company_id), 250_000);

        let recipient_sh = cap_table[1].0;
        let h_board_tf: [u8; 32] = mock::transact_as(
            superlexicon_company_id,
            ext_treasury_ledger,
            CallEncoder::<128>::new(const { selector("hashTransfer(address,address,uint64)") })
                .push_address(&superlexicon_company_id)
                .push_address(&recipient_sh)
                .push_u64(50_000)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();

        let auth_board_tf = [0xD4; 20];
        mock::register_hps(auth_board_tf, pe_sim::fsm_auth_dispatch);
        mock::transact_as(
            manogaran_id,
            auth_board_tf,
            CallEncoder::<192>::new(const { selector("initialize(address,address,address,bytes32,bytes32)") })
                .push_address(&reg)
                .push_address(&slx_con)
                .push_address(&ext_treasury_ledger)
                .push_bytes32(&POLICY_BOARD_RESOLUTION)
                .push_bytes32(&h_board_tf)
                .as_slice(),
        )
        .unwrap();

        // Director 1 (Manogaran) approves -> 1 of 2 directors
        mock::transact_as(manogaran_id, auth_board_tf, approve_st0.as_slice()).unwrap();
        // Negative Test N10: 1-of-2 director alone cannot finalize a 2-of-2 Board Resolution!
        assert_eq!(
            mock::transact_as(
                manogaran_id,
                auth_board_tf,
                CallEncoder::<16>::new(const { selector("finalize()") }).as_slice(),
            ),
            Err(-62)
        );
        // Director 2 (Evelyn Tan) approves -> 2 of 2 directors -> finalize -> company identity executes transfer!
        mock::transact_as(evelyn_director_id, auth_board_tf, approve_st0.as_slice()).unwrap();
        mock::transact_as(
            manogaran_id,
            auth_board_tf,
            CallEncoder::<16>::new(const { selector("finalize()") }).as_slice(),
        )
        .unwrap();
        mock::transact_as(
            superlexicon_company_id,
            ext_treasury_ledger,
            CallEncoder::<160>::new(const { selector("transfer(address,address,uint64,address)") })
                .push_address(&superlexicon_company_id)
                .push_address(&recipient_sh)
                .push_u64(50_000)
                .push_address(&auth_board_tf)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(bal_of(ext_treasury_ledger, superlexicon_company_id), 200_000);
        assert_eq!(bal_of(ext_treasury_ledger, recipient_sh), 50_000);
    }

    #[test]
    fn three_step_share_transfer_auction_clearing_and_prorata_regimes() {
        use hps_sdk::governance::{
            ERR_STEP2_SELLER_INELIGIBLE_STEP3, ERR_WRONG_AUCTION_STEP,
            POLICY_SHAREHOLDER_SUPERMAJORITY, POLICY_SUPER_GOVERNANCE,
        };

        mod auc_full_sim {
            use super::*;
            use hps_sdk::abi::CalldataReader;
            use hps_sdk::governance::{
                share_transfer_auction_policy_spec, AuctionBook, AuctionOrder,
                ERR_NOT_EXISTING_SHAREHOLDER, ERR_STEP2_SELLER_INELIGIBLE_STEP3,
                ERR_WRONG_AUCTION_STEP, MAX_ENCODED_AUCTION_BOOK_BYTES, MAX_ENCODED_POLICY_BYTES,
                ORDER_SIDE_BUY_STEP1, ORDER_SIDE_BUY_STEP3, ORDER_SIDE_SELL_STEP2,
            };
            use hps_sdk::storage::KeyBuilder;
            use hps_sdk::{call, context, ret, selector, storage};

            pub fn reg_dispatch(raw: &[u8]) -> i32 {
                let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("isValidIdentity(address)") } {
                    let id = args.address(0).unwrap();
                    ret::write_bool(id != [0u8; 20] && id[0] != 0xEE);
                    return 0;
                }
                if sel == const { selector("isValidAuthorizationHps(address)") } {
                    let au = args.address(0).unwrap();
                    let expected = hps_sdk::mock::dispatch_code_hash(auction_auth_dispatch);
                    ret::write_bool(context::code_hash_of(&au) == Some(expected));
                    return 0;
                }
                -2
            }

            pub fn con_dispatch(raw: &[u8]) -> i32 {
                let Some((sel, _args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("getPolicyRaw(address,bytes32)") } {
                    let spec = share_transfer_auction_policy_spec([0xA1; 20], 10, 10, 10, 50).unwrap();
                    let mut buf = [0u8; MAX_ENCODED_POLICY_BYTES];
                    let n = spec.encode(&mut buf).unwrap();
                    ret::write_abi_bytes(&buf[..n]);
                    return 0;
                }
                -2
            }

            pub fn auction_auth_dispatch(raw: &[u8]) -> i32 {
                let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("initializeTransferAuction(address,address,address)") } {
                    if storage::get_u64(b"state") != 0 {
                        return -50;
                    }
                    let reg = args.address(0).unwrap();
                    let con = args.address(1).unwrap();
                    let target = args.address(2).unwrap();
                    storage::set_address(b"reg", &reg);
                    storage::set_address(b"con", &con);
                    storage::set_address(b"target", &target);
                    storage::set(b"pol", &POLICY_SHARE_TRANSFER_AUCTION);
                    storage::set_u64(b"state", 1); // PENDING
                    let book = AuctionBook::new();
                    let mut bbuf = [0u8; MAX_ENCODED_AUCTION_BOOK_BYTES];
                    let blen = book.encode(&mut bbuf).unwrap();
                    storage::set(b"book", &bbuf[..blen]);
                    ret::write_bool(true);
                    return 0;
                }
                if sel == const { selector("placeBuyOrder(uint64,uint64)") } {
                    let price = args.u64(0).unwrap();
                    let qty = args.u64(1).unwrap();
                    let caller = context::msg_sender();
                    let now = context::block_number();
                    let mut bbuf = [0u8; MAX_ENCODED_AUCTION_BOOK_BYTES];
                    let blen = storage::get_into(b"book", &mut bbuf).unwrap();
                    let mut book = AuctionBook::decode(&bbuf[..blen]).unwrap();

                    let side = if storage::get_u64(b"started") == 0 {
                        storage::set_u64(b"started", 1);
                        storage::set_u64(b"s1", now + 10);
                        storage::set_u64(b"s2", now + 20);
                        storage::set_u64(b"s3", now + 30);
                        storage::set_u64(b"ov", now + 80);
                        ORDER_SIDE_BUY_STEP1
                    } else {
                        let s1 = storage::get_u64(b"s1");
                        let s2 = storage::get_u64(b"s2");
                        let s3 = storage::get_u64(b"s3");
                        if now <= s1 {
                            ORDER_SIDE_BUY_STEP1
                        } else if now <= s2 {
                            return ERR_WRONG_AUCTION_STEP;
                        } else if now <= s3 {
                            let sk = KeyBuilder::<32>::new().push(b"s2s:").push(&caller);
                            if storage::get_u64(sk.as_slice()) != 0 {
                                return ERR_STEP2_SELLER_INELIGIBLE_STEP3;
                            }
                            let target = storage::get_address(b"target").unwrap();
                            let bal = call::call_u64(
                                &target,
                                CallEncoder::<64>::new(const { selector("balanceOf(address)") })
                                    .push_address(&caller)
                                    .as_slice(),
                            )
                            .unwrap_or(0);
                            if bal == 0 {
                                return ERR_NOT_EXISTING_SHAREHOLDER;
                            }
                            ORDER_SIDE_BUY_STEP3
                        } else {
                            return ERR_WRONG_AUCTION_STEP;
                        }
                    };
                    let idx = book.order_count as u64;
                    book.push(AuctionOrder {
                        side,
                        trader: caller,
                        price,
                        quantity: qty,
                    });
                    let n = book.encode(&mut bbuf).unwrap();
                    storage::set(b"book", &bbuf[..n]);
                    ret::write_u64_word(idx);
                    return 0;
                }
                if sel == const { selector("placeSellOrder(uint64,uint64)") } {
                    if storage::get_u64(b"started") == 0 {
                        return ERR_WRONG_AUCTION_STEP;
                    }
                    let price = args.u64(0).unwrap();
                    let qty = args.u64(1).unwrap();
                    let caller = context::msg_sender();
                    let now = context::block_number();
                    let s1 = storage::get_u64(b"s1");
                    let s2 = storage::get_u64(b"s2");
                    if now <= s1 || now > s2 {
                        return ERR_WRONG_AUCTION_STEP;
                    }
                    let target = storage::get_address(b"target").unwrap();
                    let bal = call::call_u64(
                        &target,
                        CallEncoder::<64>::new(const { selector("balanceOf(address)") })
                            .push_address(&caller)
                            .as_slice(),
                    )
                    .unwrap_or(0);
                    if bal == 0 {
                        return ERR_NOT_EXISTING_SHAREHOLDER;
                    }
                    if qty > bal {
                        return -16;
                    }
                    let sk = KeyBuilder::<32>::new().push(b"s2s:").push(&caller);
                    storage::set_u64(sk.as_slice(), 1);
                    let mut bbuf = [0u8; MAX_ENCODED_AUCTION_BOOK_BYTES];
                    let blen = storage::get_into(b"book", &mut bbuf).unwrap();
                    let mut book = AuctionBook::decode(&bbuf[..blen]).unwrap();
                    let idx = book.order_count as u64;
                    book.push(AuctionOrder {
                        side: ORDER_SIDE_SELL_STEP2,
                        trader: caller,
                        price,
                        quantity: qty,
                    });
                    let n = book.encode(&mut bbuf).unwrap();
                    storage::set(b"book", &bbuf[..n]);
                    ret::write_u64_word(idx);
                    return 0;
                }
                if sel == const { selector("consumeAuction(address,bytes32,address)") } {
                    if storage::get_u64(b"used") != 0 {
                        return -56;
                    }
                    if storage::get_u64(b"started") == 0 {
                        return -57;
                    }
                    let now = context::block_number();
                    if now <= storage::get_u64(b"s3") {
                        return ERR_WRONG_AUCTION_STEP;
                    }
                    if now > storage::get_u64(b"ov") {
                        return -55;
                    }
                    if context::msg_sender() != storage::get_address(b"target").unwrap() {
                        return -58;
                    }
                    if args.address(0).unwrap() != storage::get_address(b"con").unwrap()
                        || args.bytes32(1).unwrap() != storage::get_bytes32(b"pol").unwrap()
                    {
                        return -59;
                    }
                    storage::set_u64(b"used", 1);
                    let mut bbuf = [0u8; MAX_ENCODED_AUCTION_BOOK_BYTES];
                    let blen = storage::get_into(b"book", &mut bbuf).unwrap();
                    ret::write_abi_bytes(&bbuf[..blen]);
                    return 0;
                }
                -2
            }
        }

        mock::reset();
        let reg = [0x10; 20];
        let con = [0x20; 20];
        let ledger_a = [0x31; 20];
        let ledger_b = [0x32; 20];
        let auth_auc_a = [0x41; 20];
        let auth_auc_b = [0x42; 20];

        mock::register_hps(reg, auc_full_sim::reg_dispatch);
        mock::register_hps(con, auc_full_sim::con_dispatch);
        mock::register_hps(ledger_a, dispatch_calldata);
        mock::register_hps(ledger_b, dispatch_calldata);
        mock::register_hps(auth_auc_a, auc_full_sim::auction_auth_dispatch);
        mock::register_hps(auth_auc_b, auc_full_sim::auction_auth_dispatch);

        let bal_of = |ledger: [u8; 20], who: [u8; 20]| -> u64 {
            let out = mock::transact_as(
                who,
                ledger,
                CallEncoder::<64>::new(const { selector("balanceOf(address)") })
                    .push_address(&who)
                    .as_slice(),
            )
            .unwrap();
            u64::from_be_bytes(out[24..32].try_into().unwrap())
        };

        // =========================================================================
        // REGIME A: Total Buying Quantity (20,000) > Total Selling Quantity (10,000)
        // -> Fill crossing sell orders 100%, and pro-rate crossing buy orders
        //    proportional to their ORIGINAL BUY ORDER QUANTITIES!
        // =========================================================================
        let seller_a = [0xA1; 20]; // 50,000 shares
        let seller_b = [0xA2; 20]; // 20,000 shares
        let seller_high = [0xA3; 20]; // 10,000 shares (asks too high a price)
        let sh_buyer_3 = [0xA4; 20]; // 20,000 shares (does NOT sell in Step 2 -> buys in Step 3)
        let buyer_1 = [0xB1; 20]; // external investor (0 shares)
        let buyer_2 = [0xB2; 20]; // external investor (0 shares)
        let buyer_low = [0xB3; 20]; // external investor (0 shares, bids too low a price)

        let init_a = encode_ledger_init(
            reg,
            b"SLX-COMMON",
            0,
            &[
                (seller_a, 50_000),
                (seller_b, 20_000),
                (seller_high, 10_000),
                (sh_buyer_3, 20_000),
            ],
            &[
                (ACTION_SUPER, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_ISSUE, con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_CANCEL, con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_TRANSFER, con, POLICY_SHARE_TRANSFER_AUCTION),
                (ACTION_APPROVE, [0u8; 20], POLICY_HOLDER_SELF),
            ],
        );
        mock::transact_as(seller_a, ledger_a, &init_a).unwrap();

        mock::set_block_number(100);
        mock::transact_as(
            buyer_1,
            auth_auc_a,
            CallEncoder::<128>::new(const { selector("initializeTransferAuction(address,address,address)") })
            .push_address(&reg)
            .push_address(&con)
            .push_address(&ledger_a)
            .as_slice(),
        )
        .unwrap();

        let buy_cd = |price: u64, qty: u64| {
            CallEncoder::<96>::new(const { selector("placeBuyOrder(uint64,uint64)") })
                .push_u64(price)
                .push_u64(qty)
        };
        let sell_cd = |price: u64, qty: u64| {
            CallEncoder::<96>::new(const { selector("placeSellOrder(uint64,uint64)") })
                .push_u64(price)
                .push_u64(qty)
        };

        // Step 1 (blocks 100..=110): First potential buyer starts clock; interested buyers place orders
        mock::transact_as(buyer_1, auth_auc_a, buy_cd(120, 6_000).as_slice()).unwrap();
        mock::set_block_number(105);
        mock::transact_as(buyer_2, auth_auc_a, buy_cd(110, 8_000).as_slice()).unwrap();
        mock::transact_as(buyer_low, auth_auc_a, buy_cd(90, 5_000).as_slice()).unwrap();

        // Step 2 (blocks 111..=120): Existing shareholders place sell orders
        mock::set_block_number(112);
        mock::transact_as(seller_a, auth_auc_a, sell_cd(100, 6_000).as_slice()).unwrap();
        mock::transact_as(seller_b, auth_auc_a, sell_cd(110, 4_000).as_slice()).unwrap();
        mock::transact_as(seller_high, auth_auc_a, sell_cd(140, 3_000).as_slice()).unwrap();

        // Step 3 (blocks 121..=130): Remaining non-selling shareholder `sh_buyer_3` places buy order
        mock::set_block_number(125);
        assert_eq!(
            mock::transact_as(seller_a, auth_auc_a, buy_cd(115, 2_000).as_slice()),
            Err(ERR_STEP2_SELLER_INELIGIBLE_STEP3)
        );
        mock::transact_as(sh_buyer_3, auth_auc_a, buy_cd(115, 6_000).as_slice()).unwrap();

        // Premature settlement before Step 3 ends (block 130 <= 130) MUST revert!
        mock::set_block_number(130);
        assert_eq!(
            mock::transact_as(
                buyer_1,
                ledger_a,
                CallEncoder::<64>::new(const { selector("settleTransferAuction(address)") })
                    .push_address(&auth_auc_a)
                    .as_slice(),
            ),
            Err(ERR_WRONG_AUCTION_STEP)
        );

        // Step 4 (block 131 > 130): Settle auction on `ledger_a`!
        mock::set_block_number(131);
        let settle_out = mock::transact_as(
            buyer_1,
            ledger_a,
            CallEncoder::<64>::new(const { selector("settleTransferAuction(address)") })
                .push_address(&auth_auc_a)
                .as_slice(),
        )
        .unwrap();
        let clearing_price_a = u64::from_be_bytes(settle_out[24..32].try_into().unwrap());
        let matched_qty_a = u64::from_be_bytes(settle_out[56..64].try_into().unwrap());
        let buy_demand_a = u64::from_be_bytes(settle_out[88..96].try_into().unwrap());
        let sell_supply_a = u64::from_be_bytes(settle_out[120..128].try_into().unwrap());

        assert_eq!(clearing_price_a, 110);
        assert_eq!(matched_qty_a, 10_000);
        assert_eq!(buy_demand_a, 20_000);
        assert_eq!(sell_supply_a, 10_000);

        // Verify Regime A balances:
        // - Crossing sellers (`seller_a` 6,000, `seller_b` 4,000) filled 100%
        // - Non-crossing seller (`seller_high` @ 140) untouched
        // - Crossing buyers (`buyer_1` 6,000, `buyer_2` 8,000, `sh_buyer_3` 6,000) pro-rated
        //   by original buy order quantities (30% : 40% : 30% of 10,000 = 3,000 : 4,000 : 3,000)
        // - Non-crossing buyer (`buyer_low` @ 90) receives 0
        assert_eq!(bal_of(ledger_a, seller_a), 44_000);
        assert_eq!(bal_of(ledger_a, seller_b), 16_000);
        assert_eq!(bal_of(ledger_a, seller_high), 10_000);
        assert_eq!(bal_of(ledger_a, buyer_1), 3_000);
        assert_eq!(bal_of(ledger_a, buyer_2), 4_000);
        assert_eq!(bal_of(ledger_a, sh_buyer_3), 23_000);
        assert_eq!(bal_of(ledger_a, buyer_low), 0);

        // =========================================================================
        // REGIME B: Total Selling Quantity (45,000) > Total Buying Quantity (10,000)
        // -> Fill crossing buy orders 100%, and pro-rate crossing sell orders
        //    to the PERCENTAGE OF EXISTING HOLDING of each shareholder
        //    (60,000 : 20,000 : 20,000 = 60% : 20% : 20%), NOT their equal 15,000 order quantities!
        // =========================================================================
        let sh_1 = [0xC1; 20]; // holds 60,000 shares (60% of selling shareholders' holdings)
        let sh_2 = [0xC2; 20]; // holds 20,000 shares (20% of selling shareholders' holdings)
        let sh_3 = [0xC3; 20]; // holds 20,000 shares (20% of selling shareholders' holdings)
        let sh_4 = [0xC4; 20]; // holds 10,000 shares (does not sell in Step 2 -> buys in Step 3)
        let ext_buyer = [0xD1; 20]; // external investor (0 shares)

        let init_b = encode_ledger_init(
            reg,
            b"SLX-COMMON",
            0,
            &[
                (sh_1, 60_000),
                (sh_2, 20_000),
                (sh_3, 20_000),
                (sh_4, 10_000),
            ],
            &[
                (ACTION_SUPER, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_ISSUE, con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_CANCEL, con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_TRANSFER, con, POLICY_SHARE_TRANSFER_AUCTION),
                (ACTION_APPROVE, [0u8; 20], POLICY_HOLDER_SELF),
            ],
        );
        mock::transact_as(sh_1, ledger_b, &init_b).unwrap();

        mock::set_block_number(200);
        mock::transact_as(
            ext_buyer,
            auth_auc_b,
            CallEncoder::<128>::new(const { selector("initializeTransferAuction(address,address,address)") })
            .push_address(&reg)
            .push_address(&con)
            .push_address(&ledger_b)
            .as_slice(),
        )
        .unwrap();

        // Step 1 (blocks 200..=210): `ext_buyer` places buy order for 7,000 shares @ 100
        mock::transact_as(ext_buyer, auth_auc_b, buy_cd(100, 7_000).as_slice()).unwrap();

        // Step 2 (blocks 211..=220): `sh_1`, `sh_2`, `sh_3` each place an IDENTICAL sell order
        // for 15,000 shares @ 100 (total selling quantity = 45,000).
        mock::set_block_number(215);
        mock::transact_as(sh_1, auth_auc_b, sell_cd(100, 15_000).as_slice()).unwrap();
        mock::transact_as(sh_2, auth_auc_b, sell_cd(100, 15_000).as_slice()).unwrap();
        mock::transact_as(sh_3, auth_auc_b, sell_cd(100, 15_000).as_slice()).unwrap();

        // Step 3 (blocks 221..=230): non-selling shareholder `sh_4` places buy order for 3,000 shares @ 100
        // (total buying quantity = 7,000 + 3,000 = 10,000 < 45,000 selling quantity).
        mock::set_block_number(225);
        mock::transact_as(sh_4, auth_auc_b, buy_cd(100, 3_000).as_slice()).unwrap();

        // Step 4 (block 231 > 230): Pass `auth_auc_b` directly to `ledger_b.transfer(...)`!
        mock::set_block_number(231);
        mock::transact_as(
            sh_1,
            ledger_b,
            CallEncoder::<160>::new(const { selector("transfer(address,address,uint64,address)") })
                .push_address(&[0u8; 20])
                .push_address(&[0u8; 20])
                .push_u64(0)
                .push_address(&auth_auc_b)
                .as_slice(),
        )
        .unwrap();

        // Verify Regime B balances:
        // - Crossing buyers filled 100%: `ext_buyer` gets 7,000, `sh_4` gets 3,000 (10,000 -> 13,000).
        // - Crossing sellers filled pro-rata to EXISTING HOLDING (60,000 : 20,000 : 20,000 = 60% : 20% : 20%),
        //   NOT their equal 15,000 sell order quantities:
        //   * `sh_1` sells 6,000 shares (60,000 -> 54,000)
        //   * `sh_2` sells 2,000 shares (20,000 -> 18,000)
        //   * `sh_3` sells 2,000 shares (20,000 -> 18,000)
        assert_eq!(bal_of(ledger_b, ext_buyer), 7_000);
        assert_eq!(bal_of(ledger_b, sh_4), 13_000);
        assert_eq!(bal_of(ledger_b, sh_1), 54_000);
        assert_eq!(bal_of(ledger_b, sh_2), 18_000);
        assert_eq!(bal_of(ledger_b, sh_3), 18_000);
    }

    #[test]
    fn bank_account_ledgers_and_escrowed_share_transfer_auction_settlement() {
        use hps_sdk::governance::{
            POLICY_BANK_ORACLE, POLICY_SHAREHOLDER_SUPERMAJORITY, POLICY_SHARE_TRANSFER_AUCTION,
            POLICY_SUPER_GOVERNANCE,
        };

        mod reg_stub_3 {
            use hps_sdk::abi::CalldataReader;
            use hps_sdk::{ret, selector};
            pub fn dispatch(raw: &[u8]) -> i32 {
                let Some((sel, _args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("isValidIdentity(address)") }
                    || sel == const { selector("isValidAuthorizationHps(address)") }
                {
                    ret::write_bool(true);
                    return 0;
                }
                -2
            }
        }

        mod auth_stub_3 {
            use hps_sdk::abi::CalldataReader;
            use hps_sdk::{ret, selector, storage};
            pub fn dispatch(raw: &[u8]) -> i32 {
                let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("arm(address,address,bytes32,bytes32)") } {
                    storage::set_address(b"con", &args.address(1).unwrap());
                    storage::set(b"pol", &args.bytes32(2).unwrap());
                    storage::set(b"hash", &args.bytes32(3).unwrap());
                    storage::set_u64(b"used", 0);
                    return 0;
                }
                if sel == const { selector("consume(address,bytes32,bytes32,address)") } {
                    if storage::get_u64(b"used") != 0 {
                        return -68;
                    }
                    if args.address(0).unwrap() != storage::get_address(b"con").unwrap()
                        || args.bytes32(1).unwrap() != storage::get_bytes32(b"pol").unwrap()
                        || args.bytes32(2).unwrap() != storage::get_bytes32(b"hash").unwrap()
                    {
                        return -67;
                    }
                    storage::set_u64(b"used", 1);
                    ret::write_bool(true);
                    return 0;
                }
                -2
            }
        }

        mod con_escrow_stub {
            use hps_sdk::abi::CalldataReader;
            use hps_sdk::call::{self, CallEncoder};
            use hps_sdk::{ret, selector, storage};

            pub fn dispatch(raw: &[u8]) -> i32 {
                let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("setup(address,address)") } {
                    storage::set_address(b"bank_led", &args.address(0).unwrap());
                    storage::set_address(b"clear_acct", &args.address(1).unwrap());
                    return 0;
                }
                if sel == const { selector("hasEscrowedAuction(address)") } {
                    ret::write_bool(true);
                    return 0;
                }
                if sel == const { selector("disburseAuctionCash(address,address,uint64,bool)") } {
                    let recipient = args.address(1).unwrap();
                    let amount = args.u64(2).unwrap();
                    let bank_led = storage::get_address(b"bank_led").unwrap();
                    let clear_acct = storage::get_address(b"clear_acct").unwrap();
                    let xfer = CallEncoder::<128>::new(const { selector("constitutionClearTransfer(address,address,uint64)") })
                    .push_address(&clear_acct)
                    .push_address(&recipient)
                    .push_u64(amount);
                    let ok = call::call_bool(&bank_led, xfer.as_slice()).unwrap_or(false);
                    if !ok {
                        return -16;
                    }
                    ret::write_bool(true);
                    return 0;
                }
                -2
            }
        }

        mod auc_book_stub {
            use hps_sdk::abi::CalldataReader;
            use hps_sdk::governance::{
                AuctionBook, AuctionOrder, MAX_ENCODED_AUCTION_BOOK_BYTES, ORDER_SIDE_BUY_STEP1,
                ORDER_SIDE_BUY_STEP3, ORDER_SIDE_CANCELLED, ORDER_SIDE_SELL_STEP2,
            };
            use hps_sdk::{ret, selector, storage};

            pub fn dispatch(raw: &[u8]) -> i32 {
                let Some((sel, _args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("consumeAuction(address,bytes32,address)") } {
                    if storage::get_u64(b"used") != 0 {
                        return -68;
                    }
                    storage::set_u64(b"used", 1);
                    let mut book = AuctionBook::new();
                    // Order 0: Cancelled Step 1 buy order (must be ignored by settlement!)
                    book.push(AuctionOrder {
                        side: ORDER_SIDE_CANCELLED,
                        trader: [0xB1; 20],
                        price: 200,
                        quantity: 0,
                    });
                    // Order 1: Active Step 1 buy order by buyer_1 ([0xB1; 20]) for 6,000 shares @ 110 (escrowed 660,000)
                    book.push(AuctionOrder {
                        side: ORDER_SIDE_BUY_STEP1,
                        trader: [0xB1; 20],
                        price: 110,
                        quantity: 6_000,
                    });
                    // Order 2: Active Step 2 sell order by sh_1 ([0xA1; 20]) for 5,000 shares @ 100
                    book.push(AuctionOrder {
                        side: ORDER_SIDE_SELL_STEP2,
                        trader: [0xA1; 20],
                        price: 100,
                        quantity: 5_000,
                    });
                    // Order 3: Active Step 3 buy order by sh_2 ([0xA2; 20]) for 4,000 shares @ 100 (escrowed 400,000)
                    book.push(AuctionOrder {
                        side: ORDER_SIDE_BUY_STEP3,
                        trader: [0xA2; 20],
                        price: 100,
                        quantity: 4_000,
                    });
                    let mut buf = [0u8; MAX_ENCODED_AUCTION_BOOK_BYTES];
                    let len = book.encode(&mut buf).unwrap();
                    ret::write_abi_bytes(&buf[..len]);
                    return 0;
                }
                -2
            }
        }

        mock::reset();
        let reg = [0x10; 20];
        let con = [0x20; 20];
        let bank_ledger = [0x31; 20];
        let share_ledger = [0x32; 20];
        let oracle_auth_1 = [0x41; 20];
        let oracle_auth_2 = [0x42; 20];
        let auc_auth = [0x43; 20];
        let bank_oracle_id = [0x91; 20];
        let clearing_acct = [0x99; 20];
        let sh_1 = [0xA1; 20];
        let sh_2 = [0xA2; 20];
        let buyer_1 = [0xB1; 20];
        let payee_1 = [0xB2; 20];

        mock::register_hps(reg, reg_stub_3::dispatch);
        mock::register_hps(con, con_escrow_stub::dispatch);
        mock::register_hps(bank_ledger, dispatch_calldata);
        mock::register_hps(share_ledger, dispatch_calldata);
        mock::register_hps(oracle_auth_1, auth_stub_3::dispatch);
        mock::register_hps(oracle_auth_2, auth_stub_3::dispatch);
        mock::register_hps(auc_auth, auc_book_stub::dispatch);

        // 1. Initialize Bank Account AssetLedger (`SLX-DBS-SGD`):
        // - ACTION_ISSUE & ACTION_CANCEL governed by `(con, POLICY_BANK_ORACLE)`
        // - ACTION_TRANSFER governed by `([0u8; 20], POLICY_HOLDER_SELF)` (simple client-signed transfers!)
        let init_bank = encode_ledger_init(
            reg,
            b"SLX-DBS-SGD",
            2,
            &[(buyer_1, 700_000), (sh_2, 500_000)],
            &[
                (ACTION_SUPER, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_ISSUE, con, POLICY_BANK_ORACLE),
                (ACTION_CANCEL, con, POLICY_BANK_ORACLE),
                (ACTION_TRANSFER, [0u8; 20], POLICY_HOLDER_SELF),
                (ACTION_APPROVE, [0u8; 20], POLICY_HOLDER_SELF),
            ],
        );
        mock::transact_as(sh_1, bank_ledger, &init_bank).unwrap();

        let bal_of = |led: [u8; 20], id: [u8; 20]| -> u64 {
            let cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") }).push_address(&id);
            let out = mock::transact_as(sh_1, led, cd.as_slice()).unwrap();
            u64::from_be_bytes(out[24..32].try_into().unwrap())
        };

        // 2. Bank Oracle (`bank_oracle_id`) credits an incoming deposit of 200,000 to `buyer_1` (`issue`)
        // and debits an outgoing withdrawal of 40,000 from `buyer_1` (`cancel`):
        let h_dep: [u8; 32] = mock::transact_as(
            bank_oracle_id,
            bank_ledger,
            CallEncoder::<96>::new(const { selector("hashIssue(address,uint64)") })
                .push_address(&buyer_1)
                .push_u64(200_000)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            bank_oracle_id,
            oracle_auth_1,
            CallEncoder::<160>::new(const { selector("arm(address,address,bytes32,bytes32)") })
                .push_address(&bank_ledger)
                .push_address(&con)
                .push_bytes32(&POLICY_BANK_ORACLE)
                .push_bytes32(&h_dep)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            bank_oracle_id,
            bank_ledger,
            CallEncoder::<128>::new(const { selector("issue(address,uint64,address)") })
                .push_address(&buyer_1)
                .push_u64(200_000)
                .push_address(&oracle_auth_1)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(bal_of(bank_ledger, buyer_1), 900_000);

        let h_wd: [u8; 32] = mock::transact_as(
            bank_oracle_id,
            bank_ledger,
            CallEncoder::<96>::new(const { selector("hashCancel(address,uint64)") })
                .push_address(&buyer_1)
                .push_u64(40_000)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            bank_oracle_id,
            oracle_auth_2,
            CallEncoder::<160>::new(const { selector("arm(address,address,bytes32,bytes32)") })
                .push_address(&bank_ledger)
                .push_address(&con)
                .push_bytes32(&POLICY_BANK_ORACLE)
                .push_bytes32(&h_wd)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            bank_oracle_id,
            bank_ledger,
            CallEncoder::<128>::new(const { selector("cancel(address,uint64,address)") })
                .push_address(&buyer_1)
                .push_u64(40_000)
                .push_address(&oracle_auth_2)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(bal_of(bank_ledger, buyer_1), 860_000);

        // 3. Simple client-signed transfer on `bank_ledger` (`transferDirect` and `transfer(..., 0x0)`):
        // `buyer_1` signs a direct transfer of 50,000 to `payee_1` without needing an Authorization HPS!
        mock::transact_as(
            buyer_1,
            bank_ledger,
            CallEncoder::<96>::new(const { selector("transferDirect(address,uint64)") })
                .push_address(&payee_1)
                .push_u64(50_000)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(bal_of(bank_ledger, buyer_1), 810_000);
        assert_eq!(bal_of(bank_ledger, payee_1), 50_000);

        // 4. End-of-Auction Share + Bank Balance Settlement:
        // Setup `con` with `(bank_ledger, clearing_acct)` and clear buyer escrows into `clearing_acct`:
        // - `buyer_1` escrows `110 * 6,000 = 660,000` (leaving `810,000 - 660,000 = 150,000` in `buyer_1`)
        // - `sh_2` escrows `100 * 4,000 = 400,000` (leaving `500,000 - 400,000 = 100,000` in `sh_2`)
        // Total in `clearing_acct` = 1,060,000.
        mock::transact_as(
            sh_1,
            con,
            CallEncoder::<96>::new(const { selector("setup(address,address)") })
                .push_address(&bank_ledger)
                .push_address(&clearing_acct)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            con,
            bank_ledger,
            CallEncoder::<128>::new(const { selector("constitutionClearTransfer(address,address,uint64)") })
            .push_address(&buyer_1)
            .push_address(&clearing_acct)
            .push_u64(660_000)
            .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            con,
            bank_ledger,
            CallEncoder::<128>::new(const { selector("constitutionClearTransfer(address,address,uint64)") })
            .push_address(&sh_2)
            .push_address(&clearing_acct)
            .push_u64(400_000)
            .as_slice(),
        )
        .unwrap();
        assert_eq!(bal_of(bank_ledger, clearing_acct), 1_060_000);

        // Initialize `share_ledger` (`sh_1` holds 50,000 shares, `sh_2` holds 10,000 shares)
        let init_shares = encode_ledger_init(
            reg,
            b"SLX-COMMON",
            0,
            &[(sh_1, 50_000), (sh_2, 10_000)],
            &[
                (ACTION_SUPER, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_ISSUE, con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_CANCEL, con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_TRANSFER, con, POLICY_SHARE_TRANSFER_AUCTION),
                (ACTION_APPROVE, [0u8; 20], POLICY_HOLDER_SELF),
            ],
        );
        mock::transact_as(sh_1, share_ledger, &init_shares).unwrap();

        // Settle auction on `share_ledger`:
        // - Crossing price P* = 100 (demand = 6,000 + 4,000 = 10,000 > supply = 5,000)
        // - Buyers pro-rated 60% / 40%:
        //   * `buyer_1` receives 3,000 shares @ P*=100 (cost = 300,000; refund from 660,000 escrow = 360,000 -> final bank bal = 150,000 + 360,000 = 510,000)
        //   * `sh_2` receives 2,000 shares @ P*=100 (cost = 200,000; refund from 400,000 escrow = 200,000 -> final bank bal = 100,000 + 200,000 = 300,000)
        // - Seller `sh_1` sells 5,000 shares @ P*=100 and receives 500,000 in `bank_ledger`!
        // - `clearing_acct` balance returns to 0!
        let settle_out = mock::transact_as(
            sh_1,
            share_ledger,
            CallEncoder::<64>::new(const { selector("settleTransferAuction(address)") })
                .push_address(&auc_auth)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(u64::from_be_bytes(settle_out[24..32].try_into().unwrap()), 100);
        assert_eq!(u64::from_be_bytes(settle_out[56..64].try_into().unwrap()), 5_000);

        // Verify share balances
        assert_eq!(bal_of(share_ledger, sh_1), 45_000);
        assert_eq!(bal_of(share_ledger, buyer_1), 3_000);
        assert_eq!(bal_of(share_ledger, sh_2), 12_000);

        // Verify bank sub-account balances after DvP cash settlement & refunds
        assert_eq!(bal_of(bank_ledger, sh_1), 500_000);
        assert_eq!(bal_of(bank_ledger, buyer_1), 510_000);
        assert_eq!(bal_of(bank_ledger, sh_2), 300_000);
        assert_eq!(bal_of(bank_ledger, clearing_acct), 0);
    }

    #[test]
    fn security_audit_blocks_dex_drain_multi_order_seller_exploit_and_fractional_wipeout() {
        use hps_sdk::governance::{
            AuctionBook, AuctionOrder, ORDER_SIDE_BUY_STEP1, ORDER_SIDE_SELL_STEP2,
            POLICY_SHAREHOLDER_SUPERMAJORITY, POLICY_SUPER_GOVERNANCE,
        };
        mock::reset();
        let reg = [0x10; 20];
        let con = [0x20; 20];
        let sc_mod = [0x5C; 20];
        let fake_dex = [0xDE; 20];
        let share_led = [0x31; 20];
        let cash_led = [0x32; 20];
        let auc_auth = [0x41; 20];

        let alice = [0xA1; 20]; // 1,000 shares (attempts 10x multi-order sell exploit!)
        let bob = [0xB1; 20];   // 1,000 shares (honest single sell order)
        let minor = [0xC1; 20]; // 7 shares (protected against fractional reverse-split wipeout!)
        let buyer = [0xD1; 20];
        let attacker = [0xE1; 20];

        mock::register_hps(reg, |raw| {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("isValidIdentity(address)") }
                || sel == const { selector("isValidAuthorizationHps(address)") }
            {
                ret::write_bool(args.address(0).unwrap() != [0u8; 20]);
                return 0;
            }
            -2
        });
        mock::register_hps(con, |raw| {
            let Some((sel, _args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("state()") } {
                ret::write_u64_word(2);
                return 0;
            }
            if sel == const { selector("equitySettlementModule()") } {
                ret::write_address(&[0x5C; 20]);
                return 0;
            }
            if sel == const { selector("isAuthorizedModule(address,bytes32)") } {
                ret::write_bool(true);
                return 0;
            }
            if sel == const { selector("validateCapitalProcessAuth(address,address,bytes32)") } {
                ret::write_bool(true);
                return 0;
            }
            -2
        });
        mock::register_hps(share_led, dispatch_calldata);
        mock::register_hps(cash_led, dispatch_calldata);
        mock::register_hps(auc_auth, |raw| {
            let Some((sel, _args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("consumeAuction(address,bytes32,address)") } {
                if storage::get_u64(b"used") == 1 {
                    return -68;
                }
                storage::set_u64(b"used", 1);
                let mut book = AuctionBook::new();
                // Buyer bids 1,000 shares @ 50 SGD
                assert!(book.push(AuctionOrder {
                    side: ORDER_SIDE_BUY_STEP1,
                    trader: [0xD1; 20],
                    price: 50,
                    quantity: 1_000,
                }));
                // Alice splits her 1,000 shares into TEN 1,000-share sell orders (attempting 10x weight!)
                for _ in 0..10 {
                    assert!(book.push(AuctionOrder {
                        side: ORDER_SIDE_SELL_STEP2,
                        trader: [0xA1; 20],
                        price: 50,
                        quantity: 1_000,
                    }));
                }
                // Bob submits ONE 1,000-share sell order
                assert!(book.push(AuctionOrder {
                    side: ORDER_SIDE_SELL_STEP2,
                    trader: [0xB1; 20],
                    price: 50,
                    quantity: 1_000,
                }));
                let mut enc = [0u8; 1024];
                let n = book.encode(&mut enc).unwrap();
                ret::write_abi_bytes(&enc[..n]);
                return 0;
            }
            -2
        });

        let init_shares = encode_ledger_init(
            reg,
            b"AUDIT-SH",
            0,
            &[(alice, 1_000), (bob, 1_000), (minor, 7)],
            &[
                (ACTION_SUPER, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_ISSUE, con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_CANCEL, con, POLICY_SHAREHOLDER_SUPERMAJORITY),
                (ACTION_TRANSFER, con, POLICY_SHARE_TRANSFER_AUCTION),
                (ACTION_APPROVE, [0u8; 20], POLICY_HOLDER_SELF),
            ],
        );
        mock::transact_as(alice, share_led, &init_shares).unwrap();

        let init_cash = encode_ledger_init(
            reg,
            b"SGD-CASH",
            0,
            &[(alice, 500_000)],
            &[
                (ACTION_SUPER, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_ISSUE, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_CANCEL, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_TRANSFER, [0u8; 20], POLICY_HOLDER_SELF),
                (ACTION_APPROVE, [0u8; 20], POLICY_HOLDER_SELF),
            ],
        );
        mock::transact_as(alice, cash_led, &init_cash).unwrap();

        // 1. CRITICAL-01: `setAttachedDex` is completely forbidden on restricted share ledgers (-109),
        //    and zero-auth `setAttachedDex(..., 0x0)` on non-zero-supply cash ledgers MUST REVERT!
        assert_eq!(
            mock::transact_as(
                alice,
                share_led,
                CallEncoder::<96>::new(const { selector("setAttachedDex(address,address)") })
                    .push_address(&fake_dex)
                    .push_address(&[0u8; 20])
                    .as_slice(),
            ),
            Err(ERR_DEX_FORBIDDEN_ON_SHARES)
        );
        assert!(
            mock::transact_as(
                attacker,
                cash_led,
                CallEncoder::<96>::new(const { selector("setAttachedDex(address,address)") })
                    .push_address(&fake_dex)
                    .push_address(&[0u8; 20])
                    .as_slice(),
            )
            .is_err()
        );
        assert!(
            mock::transact_as(
                alice,
                cash_led,
                CallEncoder::<96>::new(const { selector("setAttachedDex(address,address)") })
                    .push_address(&fake_dex)
                    .push_address(&[0u8; 20])
                    .as_slice(),
            )
            .is_err()
        );

        // 2. CRITICAL-03: Direct `settleTransferAuction` bypassing `ShareCapital` (`sc_mod`) MUST REVERT (-95)!
        assert_eq!(
            mock::transact_as(
                buyer,
                share_led,
                CallEncoder::<64>::new(const { selector("settleTransferAuction(address)") })
                    .push_address(&auc_auth)
                    .as_slice(),
            ),
            Err(ERR_UNAUTHORIZED_MODULE)
        );

        // 3. HIGH-06: Settling via `sc_mod` neutralizes Alice's 10x multi-order sell exploit -> exact 500 / 500 split!
        let settle_res = mock::transact_as(
            sc_mod,
            share_led,
            CallEncoder::<64>::new(const { selector("settleTransferAuction(address)") })
                .push_address(&auc_auth)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(u64::from_be_bytes(settle_res[24..32].try_into().unwrap()), 50);
        assert_eq!(u64::from_be_bytes(settle_res[56..64].try_into().unwrap()), 1_000);

        let bal_of = |who: [u8; 20]| -> u64 {
            let b = mock::transact_as(
                alice,
                share_led,
                CallEncoder::<64>::new(const { selector("balanceOf(address)") })
                    .push_address(&who)
                    .as_slice(),
            )
            .unwrap();
            u64::from_be_bytes(b[24..32].try_into().unwrap())
        };
        assert_eq!(bal_of(alice), 500);
        assert_eq!(bal_of(bob), 500);
        assert_eq!(bal_of(buyer), 1_000);

        // 4. HIGH-07: Reverse split that would wipe out `minor` (`7 < 10`) MUST REVERT with `ERR_FRACTIONAL_SHARE_WIPEOUT (-105)`!
        assert_eq!(
            mock::transact_as(
                sc_mod,
                share_led,
                CallEncoder::<64>::new(const { selector("charterModuleReverseSplit(uint64)") })
                    .push_u64(10)
                    .as_slice(),
            ),
            Err(ERR_FRACTIONAL_SHARE_WIPEOUT)
        );
    }

    #[test]
    fn test_multi_protocol_pusd_authorized_clearers() {
        use hps_sdk::governance::POLICY_SUPER_GOVERNANCE;
        mock::reset();
        let reg = [0x99; 20];
        let con = [0xC0; 20];
        let pusd_led = [0xD0; 20];
        let creator = [0xA1; 20];
        let shopper = [0xB1; 20];
        let merchant = [0xB2; 20];
        let dex_spot = [0xE1; 20];
        let dex_futures = [0xE2; 20];
        let storefront = [0xE3; 20];
        let rogue_clearer = [0xEE; 20];

        mock::register_hps(pusd_led, dispatch_calldata);
        mock::register_hps(reg, |_cd| {
            ret::write_bool(true);
            0
        });
        mock::register_hps(con, |cd| {
            let mut sel = [0u8; 4];
            sel.copy_from_slice(&cd[..4]);
            if sel == selector("equitySettlementModule()") {
                ret::write_address(&[0u8; 20]);
                return 0;
            }
            ret::write_bool(false);
            0
        });

        let init_pusd = encode_ledger_init(
            reg,
            b"PUSD",
            4,
            &[(creator, 10_000_000_000), (shopper, 250_000_000)],
            &[
                (ACTION_SUPER, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_ISSUE, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_CANCEL, con, POLICY_SUPER_GOVERNANCE),
                (ACTION_TRANSFER, [0u8; 20], POLICY_HOLDER_SELF),
                (ACTION_APPROVE, [0u8; 20], POLICY_HOLDER_SELF),
            ],
        );
        mock::transact_as(creator, pusd_led, &init_pusd).unwrap();

        // Primary Spot DEX attaches via `setAttachedDex`, while Futures DEX & Storefront attach via `setAuthorizedClearer`
        mock::transact_as(
            creator,
            pusd_led,
            CallEncoder::<96>::new(const { selector("setAttachedDex(address,address)") })
                .push_address(&dex_spot)
                .push_address(&[0u8; 20])
                .as_slice(),
        )
        .unwrap();

        for clearer in [dex_futures, storefront] {
            mock::transact_as(
                creator,
                pusd_led,
                CallEncoder::<128>::new(const { selector("setAuthorizedClearer(address,bool,address)") })
                    .push_address(&clearer)
                    .push_bool(true)
                    .push_address(&[0u8; 20])
                    .as_slice(),
            )
            .unwrap();
        }

        let is_clearer = |who: [u8; 20]| -> bool {
            let out = mock::transact_as(
                creator,
                pusd_led,
                CallEncoder::<64>::new(const { selector("isAuthorizedClearer(address)") })
                    .push_address(&who)
                    .as_slice(),
            )
            .unwrap();
            out[31] == 1
        };
        assert!(is_clearer(dex_spot));
        assert!(is_clearer(dex_futures));
        assert!(is_clearer(storefront));
        assert!(!is_clearer(rogue_clearer));

        // Spot DEX & Futures DEX both clear `PUSD` via `dexTransfer`, and Storefront clears via `charterModuleClearTransfer`
        mock::transact_as(
            dex_spot,
            pusd_led,
            CallEncoder::<128>::new(const { selector("dexTransfer(address,address,uint64)") })
                .push_address(&shopper)
                .push_address(&merchant)
                .push_u64(50_000_000)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            dex_futures,
            pusd_led,
            CallEncoder::<128>::new(const { selector("dexTransfer(address,address,uint64)") })
                .push_address(&shopper)
                .push_address(&merchant)
                .push_u64(25_000_000)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            storefront,
            pusd_led,
            CallEncoder::<128>::new(const { selector("charterModuleClearTransfer(address,address,uint64)") })
                .push_address(&shopper)
                .push_address(&merchant)
                .push_u64(12_500_000)
                .as_slice(),
        )
        .unwrap();

        // Rogue clearer cannot call `dexTransfer`
        assert_eq!(
            mock::transact_as(
                rogue_clearer,
                pusd_led,
                CallEncoder::<128>::new(const { selector("dexTransfer(address,address,uint64)") })
                    .push_address(&shopper)
                    .push_address(&merchant)
                    .push_u64(10_000)
                    .as_slice(),
            ),
            Err(ERR_DEX_NOT_ATTACHED)
        );

        // Revoking `dex_futures` blocks further `dexTransfer` calls from it while keeping `dex_spot` & `storefront` active
        mock::transact_as(
            creator,
            pusd_led,
            CallEncoder::<128>::new(const { selector("setAuthorizedClearer(address,bool,address)") })
                .push_address(&dex_futures)
                .push_bool(false)
                .push_address(&[0u8; 20])
                .as_slice(),
        )
        .unwrap();
        assert!(!is_clearer(dex_futures));
        assert_eq!(
            mock::transact_as(
                dex_futures,
                pusd_led,
                CallEncoder::<128>::new(const { selector("dexTransfer(address,address,uint64)") })
                    .push_address(&shopper)
                    .push_address(&merchant)
                    .push_u64(10_000)
                    .as_slice(),
            ),
            Err(ERR_DEX_NOT_ATTACHED)
        );
    }
}
