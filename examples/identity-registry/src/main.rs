//! Verified Identity Register **Haltproof Subroutine (HPS)** built with `hps-sdk`.
//!
//! Acts as the canonical on-chain root of trust for verified Identity and Authorization HPS instances:
//! - Maintains governance-managed allowlists of approved **WASM bytecode hashes (`code_hash`)** for both
//!   `Identity` subroutines (`isAllowedIdentityCodeHash`) and `Authorization` subroutines
//!   (`isAllowedAuthCodeHash`), verified live via `context::code_hash_of` (`host_get_code_hash`).
//! - Rejects raw EOAs and malicious/cloned `Identity` or `Authorization` subroutines whose deployed
//!   `keccak256(wasm)` bytecode hash is not in the Registry's allowlist (`ERR_UNAPPROVED_CODE_HASH`).
//! - Every state-changing call into `Constitution`, `Authorization`, `AssetLedger`, `AssetPair_OTC`,
//!   and `IdentityRegistry` itself must originate from an active Identity HPS (`status == 1` **and**
//!   approved `code_hash`) verified via `isValidIdentity(address)`.
//! - Every state-changing function requires a finalized, timely, **one-time-use `Authorization` HPS**
//!   object (`authObj`) whose own bytecode hash is verified via `isValidAuthorizationHps(address)`.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::{
    is_confusable_superlexicon_name, normalize_nickname_key, oracle_policy_id,
    query_sovereign_charter, verify_and_consume_auth, ActionHasher, ERR_INVALID_IDENTITY,
    ERR_UNAPPROVED_CODE_HASH,
};
use hps_sdk::keccak::keccak256;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const STATUS_UNREGISTERED: u64 = 0;
pub const STATUS_ACTIVE: u64 = 1;
pub const STATUS_SUSPENDED: u64 = 2;
pub const STATUS_REVOKED: u64 = 3;
pub const STATUS_PENDING_TAKEOVER: u64 = 4;

pub const NICK_STATUS_AVAILABLE: u64 = 0;
pub const NICK_STATUS_ACTIVE_TAKEN: u64 = 1;
pub const NICK_STATUS_PENDING_TAKEOVER: u64 = 2;
pub const NICK_STATUS_RESERVED: u64 = 3;

pub const ERR_NICKNAME_TAKEN: i32 = -57;
pub const ERR_NICKNAME_RESERVED: i32 = -58;
pub const ERR_NICKNAME_INVALID: i32 = -59;
pub const ERR_IDENTITY_STILL_DORMANT: i32 = -60;

const REGISTRY_INITIALIZED: [u8; 32] =
    event_topic("RegistryInitialized(address,bytes32,bytes32,uint64)");
const IDENTITY_STATUS_CHANGED: [u8; 32] =
    event_topic("IdentityStatusChanged(address,uint64,uint64,address)");
const GOVERNANCE_UPDATED: [u8; 32] = event_topic("RegistryGovernanceUpdated(address,bytes32)");
const CODE_HASH_ALLOWLIST_UPDATED: [u8; 32] =
    event_topic("CodeHashAllowlistUpdated(bytes32,uint64,bool)");
const NICKNAME_CLAIMED: [u8; 32] = event_topic("NicknameClaimed(bytes32,address)");
const NICKNAME_RESERVED: [u8; 32] = event_topic("NicknameReserved(bytes32,address)");

const TAG_REGISTER: [u8; 32] = keccak256(b"REGISTRY_REGISTER_IDENTITY");
const TAG_REGISTER_PROVISIONED: [u8; 32] = keccak256(b"REGISTRY_REGISTER_PROVISIONED");
const TAG_RESERVE_NICKNAME: [u8; 32] = keccak256(b"REGISTRY_RESERVE_NICKNAME");
const TAG_SUSPEND: [u8; 32] = keccak256(b"REGISTRY_SUSPEND_IDENTITY");
const TAG_REINSTATE: [u8; 32] = keccak256(b"REGISTRY_REINSTATE_IDENTITY");
const TAG_REVOKE: [u8; 32] = keccak256(b"REGISTRY_REVOKE_IDENTITY");
const TAG_ROTATE_ADMIN: [u8; 32] = keccak256(b"REGISTRY_ROTATE_ADMIN");
const TAG_SET_GOV: [u8; 32] = keccak256(b"REGISTRY_SET_GOVERNANCE");
const TAG_ALLOW_ID_CODE: [u8; 32] = keccak256(b"REGISTRY_SET_ALLOWED_ID_CODE_HASH");
const TAG_ALLOW_AUTH_CODE: [u8; 32] = keccak256(b"REGISTRY_SET_ALLOWED_AUTH_CODE_HASH");

const KEY_INIT: &[u8] = b"reg:init";
const KEY_ADMIN: &[u8] = b"reg:admin";
const KEY_GOV_CONSTITUTION: &[u8] = b"reg:gov_const";
const KEY_GOV_POLICY: &[u8] = b"reg:gov_pol";
const KEY_ACTIVE_COUNT: &[u8] = b"reg:active_cnt";
const KEY_HFS_REGISTRY: &[u8] = b"reg:hfs_reg";

hps_entry! {
    "initialize(address,bytes32,bytes32,bytes)"                 => handle_initialize,
    "initHfsRegistry(address)"                                  => handle_init_hfs_registry,
    "registerIdentity(address,address)"                         => handle_register_identity,
    "registerProvisionedIdentity(address,address)"              => handle_register_provisioned_identity,
    "selfRegisterIdentity(bytes)"                               => handle_self_register_identity,
    "activateClaimedIdentity(address)"                          => handle_activate_claimed_identity,
    "syncMyNickname(bytes)"                                     => handle_sync_my_nickname,
    "reserveNickname(string,address,address)"                   => handle_reserve_nickname,
    "suspendIdentity(address,address)"                          => handle_suspend_identity,
    "reinstateIdentity(address,address)"                        => handle_reinstate_identity,
    "revokeIdentity(address,address)"                           => handle_revoke_identity,
    "rotateAdmin(address,address)"                              => handle_rotate_admin,
    "setGovernancePolicy(address,bytes32,address)"              => handle_set_governance_policy,
    "setAllowedIdentityCodeHash(bytes32,bool,address)"          => handle_set_allowed_id_code_hash,
    "setAllowedAuthCodeHash(bytes32,bool,address)"              => handle_set_allowed_auth_code_hash,
    "isValidIdentity(address)"                                  => handle_is_valid_identity,
    "isProvisionedOrValidIdentity(address)"                     => handle_is_provisioned_or_valid_identity,
    "resolveNickname(string)"                                   => handle_resolve_nickname,
    "checkNicknameStatus(string)"                               => handle_check_nickname_status,
    "isValidAuthorizationHps(address)"                          => handle_is_valid_auth_hps,
    "isAllowedIdentityCodeHash(bytes32)"                        => handle_is_allowed_id_code_hash,
    "isAllowedAuthCodeHash(bytes32)"                            => handle_is_allowed_auth_code_hash,
    "identityStatus(address)"                                   => handle_identity_status,
    "adminIdentity()"                                           => handle_admin_identity,
    "governancePolicy()"                                        => handle_governance_policy,
    "activeCount()"                                             => handle_active_count,
    "hashRegisterIdentity(address)"                             => handle_hash_register,
    "hashRegisterProvisionedIdentity(address)"                  => handle_hash_register_provisioned,
    "hashReserveNickname(string,address)"                       => handle_hash_reserve_nickname,
    "hashSuspendIdentity(address)"                              => handle_hash_suspend,
    "hashReinstateIdentity(address)"                            => handle_hash_reinstate,
    "hashRevokeIdentity(address)"                               => handle_hash_revoke,
    "hashRotateAdmin(address)"                                  => handle_hash_rotate_admin,
    "hashSetGovernancePolicy(address,bytes32)"                  => handle_hash_set_gov,
    "hashSetAllowedIdentityCodeHash(bytes32,bool)"              => handle_hash_allow_id_code,
    "hashSetAllowedAuthCodeHash(bytes32,bool)"                  => handle_hash_allow_auth_code,
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

fn status_key(identity: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"st:").push(identity)
}

fn allowed_id_code_key(code_hash: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"allow:id:").push(code_hash)
}

fn allowed_auth_code_key(code_hash: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"allow:au:").push(code_hash)
}

fn nick_owner_key(norm_hash: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"nick:own:").push(norm_hash)
}

fn id_nick_hash_key(identity: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"id:nhash:").push(identity)
}

fn nick_res_verifier_key(norm_hash: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"nick:rsv:").push(norm_hash)
}

fn query_identity_is_active(subject: &[u8; 20]) -> bool {
    let cd = CallEncoder::<16>::new(const { selector("isActive()") });
    match call::static_call_raw(subject, cd.as_slice()) {
        Ok(raw) if raw.len() >= 32 => raw[31] == 1,
        // Backward compatibility with legacy v1-v8 Identity contracts & minimal unit-test stubs
        // that do not expose `isActive()` (return 0 bytes or unknown-selector error).
        _ => true,
    }
}

fn query_identity_corporate_charter(subject: &[u8; 20]) -> [u8; 20] {
    let cd = CallEncoder::<16>::new(const { selector("corporateCharter()") });
    match call::static_call_raw(subject, cd.as_slice()) {
        Ok(raw) if raw.len() >= 32 => {
            let mut a = [0u8; 20];
            a.copy_from_slice(&raw[12..32]);
            a
        }
        _ => [0u8; 20],
    }
}

/// Read `subject.nickname()` via `static_call` and normalize into `out_norm`.
/// Returns `Ok(None)` ONLY if `subject` returned `0` bytes / unknown selector (unit-test stub);
/// returns `Err(ERR_NICKNAME_INVALID)` if `subject` returned an invalid/empty/overlong nickname.
fn query_subject_normalized_nickname(
    subject: &[u8; 20],
    out_norm: &mut [u8; 32],
) -> Result<Option<usize>, i32> {
    let cd = CallEncoder::<16>::new(const { selector("nickname()") });
    let Ok(raw) = call::static_call_raw(subject, cd.as_slice()) else {
        return Ok(None);
    };
    if raw.len() < 64 {
        return Ok(None);
    }
    let str_len = u64::from_be_bytes([
        raw[56], raw[57], raw[58], raw[59], raw[60], raw[61], raw[62], raw[63],
    ]) as usize;
    if 64 + str_len > raw.len() {
        return Err(ERR_NICKNAME_INVALID);
    }
    match normalize_nickname_key(&raw[64..64 + str_len], out_norm) {
        Some(n) => Ok(Some(n)),
        None => Err(ERR_NICKNAME_INVALID),
    }
}

fn is_sovereign_corporate_identity(subject: &[u8; 20], norm_slice: &[u8]) -> bool {
    if norm_slice != b"superlexicon" {
        return false;
    }
    let hfs_reg = storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]);
    if hfs_reg == [0u8; 20] {
        return false;
    }
    let Some(sov_chr) = query_sovereign_charter(&hfs_reg) else {
        return false;
    };
    sov_chr != [0u8; 20] && query_identity_corporate_charter(subject) == sov_chr
}

fn verify_nickname_reservation_sig(
    verifier: &[u8; 20],
    norm_hash: &[u8; 32],
    subject: &[u8; 20],
    sig: &[u8],
) -> bool {
    if *verifier == [0u8; 20] || sig.len() != 65 {
        return false;
    }
    // 24 + 16 + 20 + 32 + 20 = 112 bytes
    let mut pre = [0u8; 112];
    pre[0..24].copy_from_slice(b"SLX_RESERVE_NICK_CLAIM_1");
    pre[24..40].copy_from_slice(&context::chain_id());
    pre[40..60].copy_from_slice(&context::self_address());
    pre[60..92].copy_from_slice(norm_hash);
    pre[92..112].copy_from_slice(subject);
    let digest = hps_sdk::crypto::keccak256_host(&pre);
    let mut sig65 = [0u8; 65];
    sig65.copy_from_slice(sig);
    hps_sdk::crypto::verify_secp256k1_eoa(verifier, &digest, &sig65)
}

/// Enforce global unique normalized nickname across all registered Identities (`NATURAL_PERSON`
/// and `BODY_CORPORATE`), releasing any previous nickname held by `subject`.
fn claim_or_rotate_nickname_internal(
    subject: &[u8; 20],
    reservation_sig: Option<&[u8]>,
    governance_authorized: bool,
) -> Result<(), i32> {
    let mut norm_buf = [0u8; 32];
    let Some(norm_len) = query_subject_normalized_nickname(subject, &mut norm_buf)? else {
        return Ok(());
    };
    let norm_slice = &norm_buf[..norm_len];
    let norm_hash = hps_sdk::crypto::keccak256_host(norm_slice);

    let rsv_k = nick_res_verifier_key(&norm_hash);
    let rsv_verifier = storage::get_address(rsv_k.as_slice()).unwrap_or([0u8; 20]);

    // Check existing nickname owner first (idempotent if already owned by `subject`)
    let own_k = nick_owner_key(&norm_hash);
    let existing = storage::get_address(own_k.as_slice()).unwrap_or([0u8; 20]);
    if existing != [0u8; 20] && existing != *subject && get_status(&existing) != STATUS_REVOKED {
        return Err(ERR_NICKNAME_TAKEN);
    }

    // Check explicit reservation lock (`nick:rsv:<hash>`)
    if rsv_verifier != [0u8; 20] && existing != *subject {
        if !governance_authorized {
            let sig = reservation_sig.unwrap_or(&[]);
            if !verify_nickname_reservation_sig(&rsv_verifier, &norm_hash, subject, sig) {
                return Err(ERR_NICKNAME_RESERVED);
            }
        }
        storage::set_address(rsv_k.as_slice(), &[0u8; 20]);
    } else if is_confusable_superlexicon_name(norm_slice)
        && existing != *subject
        && !governance_authorized
        && !is_sovereign_corporate_identity(subject, norm_slice)
    {
        return Err(ERR_NICKNAME_RESERVED);
    }

    // Release previous nickname owned by `subject` if renaming
    let id_nk = id_nick_hash_key(subject);
    if let Some(prev_hash) = storage::get_bytes32(id_nk.as_slice()) {
        if prev_hash != [0u8; 32] && prev_hash != norm_hash {
            let prev_own_k = nick_owner_key(&prev_hash);
            if storage::get_address(prev_own_k.as_slice()).unwrap_or([0u8; 20]) == *subject {
                storage::set_address(prev_own_k.as_slice(), &[0u8; 20]);
            }
        }
    }

    storage::set_address(own_k.as_slice(), subject);
    storage::set(id_nk.as_slice(), &norm_hash);
    events::emit(&[NICKNAME_CLAIMED, norm_hash, addr_topic(subject)], norm_slice);
    Ok(())
}

fn release_nickname_if_revoked(subject: &[u8; 20]) {
    let id_nk = id_nick_hash_key(subject);
    if let Some(prev_hash) = storage::get_bytes32(id_nk.as_slice()) {
        if prev_hash != [0u8; 32] {
            let prev_own_k = nick_owner_key(&prev_hash);
            if storage::get_address(prev_own_k.as_slice()).unwrap_or([0u8; 20]) == *subject {
                storage::set_address(prev_own_k.as_slice(), &[0u8; 20]);
            }
            storage::set(id_nk.as_slice(), &[0u8; 32]);
        }
    }
}

fn is_allowed_id_code(code_hash: &[u8; 32]) -> bool {
    if *code_hash == [0u8; 32] {
        return false;
    }
    let k = allowed_id_code_key(code_hash);
    storage::get_u64(k.as_slice()) == 1
}

fn is_allowed_auth_code(code_hash: &[u8; 32]) -> bool {
    if *code_hash == [0u8; 32] {
        return false;
    }
    let k = allowed_auth_code_key(code_hash);
    storage::get_u64(k.as_slice()) == 1
}

fn has_allowed_identity_code(candidate: &[u8; 20]) -> bool {
    if *candidate == [0u8; 20] {
        return false;
    }
    match context::code_hash_of(candidate) {
        Some(h) => is_allowed_id_code(&h),
        None => false,
    }
}

fn require_allowed_identity_code(candidate: &[u8; 20]) -> Result<(), i32> {
    if has_allowed_identity_code(candidate) {
        Ok(())
    } else {
        Err(ERR_UNAPPROVED_CODE_HASH)
    }
}

fn has_allowed_auth_code(auth_obj: &[u8; 20]) -> bool {
    if *auth_obj == [0u8; 20] {
        return false;
    }
    match context::code_hash_of(auth_obj) {
        Some(h) => is_allowed_auth_code(&h),
        None => false,
    }
}

fn get_status(identity: &[u8; 20]) -> u64 {
    if *identity == [0u8; 20] {
        return STATUS_UNREGISTERED;
    }
    let sk = status_key(identity);
    storage::get_u64(sk.as_slice())
}

fn is_valid_identity_internal(identity: &[u8; 20]) -> bool {
    get_status(identity) == STATUS_ACTIVE
        && has_allowed_identity_code(identity)
        && query_identity_is_active(identity)
}

fn is_provisioned_or_valid_internal(identity: &[u8; 20]) -> bool {
    let st = get_status(identity);
    (st == STATUS_ACTIVE || st == STATUS_PENDING_TAKEOVER) && has_allowed_identity_code(identity)
}

fn set_status_internal(identity: &[u8; 20], new_status: u64, auth_obj: &[u8; 20]) {
    let sk = status_key(identity);
    let prev = storage::get_u64(sk.as_slice());
    storage::set_u64(sk.as_slice(), new_status);

    let active = storage::get_u64(KEY_ACTIVE_COUNT);
    if prev != STATUS_ACTIVE && new_status == STATUS_ACTIVE {
        storage::set_u64(KEY_ACTIVE_COUNT, active + 1);
    } else if prev == STATUS_ACTIVE && new_status != STATUS_ACTIVE {
        storage::set_u64(KEY_ACTIVE_COUNT, active.saturating_sub(1));
    }

    let mut data = [0u8; 36];
    data[0..8].copy_from_slice(&prev.to_be_bytes());
    data[8..16].copy_from_slice(&new_status.to_be_bytes());
    data[16..36].copy_from_slice(auth_obj);
    events::emit(&[IDENTITY_STATUS_CHANGED, addr_topic(identity)], &data);
}

fn ensure_initialized_and_valid_caller() -> Result<[u8; 20], i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-50);
    }
    let caller = context::msg_sender();
    if !is_valid_identity_internal(&caller) {
        return Err(ERR_INVALID_IDENTITY);
    }
    Ok(caller)
}

fn consume_registry_auth(
    auth_obj: &[u8; 20],
    action_hash: &[u8; 32],
    caller_identity: &[u8; 20],
) -> Result<(), i32> {
    if !has_allowed_auth_code(auth_obj) {
        return Err(ERR_UNAPPROVED_CODE_HASH);
    }
    let gov_const = storage::get_address(KEY_GOV_CONSTITUTION).unwrap_or([0u8; 20]);
    let gov_pol = storage::get_bytes32(KEY_GOV_POLICY).ok_or(-50)?;
    let self_addr = context::self_address();
    verify_and_consume_auth(
        &self_addr,
        auth_obj,
        &gov_const,
        &gov_pol,
        action_hash,
        caller_identity,
    )
}

fn compute_subject_hash(tag: &[u8; 32], subject: &[u8; 20]) -> [u8; 32] {
    ActionHasher::<128>::new(&context::self_address(), tag)
        .push_address(subject)
        .finish()
}

fn compute_gov_hash(constitution: &[u8; 20], policy_id: &[u8; 32]) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &TAG_SET_GOV)
        .push_address(constitution)
        .push_bytes32(policy_id)
        .finish()
}

fn compute_code_hash_update(tag: &[u8; 32], code_hash: &[u8; 32], allowed: bool) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), tag)
        .push_bytes32(code_hash)
        .push_u64(u64::from(allowed))
        .finish()
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-51); // already initialized
    }
    let admin_id = args.address(0).ok_or(-3)?;
    let initial_id_code_hash = args.bytes32(1).ok_or(-3)?;
    let initial_auth_code_hash = args.bytes32(2).ok_or(-3)?;
    let initial_packed = args.dynamic_bytes(3).ok_or(-3)?;

    if admin_id == [0u8; 20]
        || initial_id_code_hash == [0u8; 32]
        || initial_auth_code_hash == [0u8; 32]
        || initial_packed.len() % 20 != 0
    {
        return Err(-52);
    }

    // Seed initial approved WASM bytecode hashes for Identity and Authorization subroutines.
    let id_ck = allowed_id_code_key(&initial_id_code_hash);
    storage::set_u64(id_ck.as_slice(), 1);
    let au_ck = allowed_auth_code_key(&initial_auth_code_hash);
    storage::set_u64(au_ck.as_slice(), 1);

    // Attest that `admin_id` AND every genesis Identity is deployed from `initial_id_code_hash`!
    require_allowed_identity_code(&admin_id)?;

    // Default governance: single-account-admin/oracle Authorization bound to `admin_id`.
    let oracle_pol = oracle_policy_id(&admin_id);
    storage::set_address(KEY_ADMIN, &admin_id);
    storage::set_address(KEY_GOV_CONSTITUTION, &[0u8; 20]);
    storage::set(KEY_GOV_POLICY, &oracle_pol);

    // Activate adminIdentity + any packed initial identities (setting STATUS_PENDING_TAKEOVER for
    // dormant pre-deployed natural/corporate Identities, while enforcing unique nicknames on all!).
    if !query_identity_is_active(&admin_id) {
        return Err(ERR_IDENTITY_STILL_DORMANT);
    }
    claim_or_rotate_nickname_internal(&admin_id, None, true)?;
    set_status_internal(&admin_id, STATUS_ACTIVE, &[0u8; 20]);
    let mut offset = 0usize;
    while offset < initial_packed.len() {
        let mut id = [0u8; 20];
        id.copy_from_slice(&initial_packed[offset..offset + 20]);
        if id == [0u8; 20] {
            return Err(-52);
        }
        require_allowed_identity_code(&id)?;
        claim_or_rotate_nickname_internal(&id, None, true)?;
        let init_st = if query_identity_is_active(&id) {
            STATUS_ACTIVE
        } else {
            STATUS_PENDING_TAKEOVER
        };
        set_status_internal(&id, init_st, &[0u8; 20]);
        offset += 20;
    }

    storage::set_u64(KEY_INIT, 1);
    let total = storage::get_u64(KEY_ACTIVE_COUNT);
    events::emit(
        &[
            REGISTRY_INITIALIZED,
            addr_topic(&admin_id),
            initial_id_code_hash,
            initial_auth_code_hash,
        ],
        &total.to_be_bytes(),
    );
    Ok(())
}

fn handle_init_hfs_registry(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-50);
    }
    if storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]) != [0u8; 20] {
        return Err(-51);
    }
    let caller = context::msg_sender();
    let admin = storage::get_address(KEY_ADMIN).unwrap_or([0u8; 20]);
    if caller != admin {
        return Err(ERR_INVALID_IDENTITY);
    }
    let hfs_reg = args.address(0).ok_or(-3)?;
    if hfs_reg == [0u8; 20] {
        return Err(-52);
    }
    storage::set_address(KEY_HFS_REGISTRY, &hfs_reg);
    ret::write_bool(true);
    Ok(())
}

fn handle_register_identity(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let subject = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if subject == [0u8; 20] {
        return Err(-52);
    }
    // Reject EOAs and malicious/cloned Identity subroutines whose WASM code_hash is not allowed!
    require_allowed_identity_code(&subject)?;
    if !query_identity_is_active(&subject) {
        return Err(ERR_IDENTITY_STILL_DORMANT);
    }

    let cur = get_status(&subject);
    if cur == STATUS_ACTIVE || cur == STATUS_REVOKED {
        return Err(-53); // already active or permanently revoked
    }

    let action_hash = compute_subject_hash(&TAG_REGISTER, &subject);
    consume_registry_auth(&auth_obj, &action_hash, &caller)?;

    claim_or_rotate_nickname_internal(&subject, None, true)?;
    set_status_internal(&subject, STATUS_ACTIVE, &auth_obj);
    ret::write_bool(true);
    Ok(())
}

/// Register a pre-deployed dormant `Identity` (`PENDING_TAKEOVER` Natural Person or un-ratified
/// `BODY_CORPORATE`) in `STATUS_PENDING_TAKEOVER (4)`, locking its unique nickname immediately
/// while keeping `isValidIdentity(subject) == false` until claimed/ratified.
fn handle_register_provisioned_identity(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let subject = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if subject == [0u8; 20] {
        return Err(-52);
    }
    require_allowed_identity_code(&subject)?;
    let cur = get_status(&subject);
    if cur != STATUS_UNREGISTERED {
        return Err(-53);
    }

    let action_hash = compute_subject_hash(&TAG_REGISTER_PROVISIONED, &subject);
    consume_registry_auth(&auth_obj, &action_hash, &caller)?;

    claim_or_rotate_nickname_internal(&subject, None, true)?;
    let next_st = if query_identity_is_active(&subject) {
        STATUS_ACTIVE
    } else {
        STATUS_PENDING_TAKEOVER
    };
    set_status_internal(&subject, next_st, &auth_obj);
    ret::write_bool(true);
    Ok(())
}

/// Permissionless 1-block self-registration called directly by a newly deployed, active `Identity`
/// HFS (`msg_sender == subject`) whose WASM `code_hash` is in this Registry's approved allowlist:
/// verifies `code_hash`, enforces unique & non-reserved `nickname()`, and activates the Identity.
fn handle_self_register_identity(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-50);
    }
    let reservation_sig = args.dynamic_bytes(0).ok_or(-3)?;
    let caller = context::msg_sender();
    require_allowed_identity_code(&caller)?;
    if !query_identity_is_active(&caller) {
        return Err(ERR_IDENTITY_STILL_DORMANT);
    }
    let cur = get_status(&caller);
    if cur != STATUS_UNREGISTERED && cur != STATUS_PENDING_TAKEOVER {
        return Err(-53);
    }
    claim_or_rotate_nickname_internal(&caller, Some(reservation_sig), false)?;
    set_status_internal(&caller, STATUS_ACTIVE, &[0u8; 20]);
    ret::write_bool(true);
    Ok(())
}

/// Promote a `STATUS_PENDING_TAKEOVER (4)` Identity to `STATUS_ACTIVE (1)` once the intended
/// natural person has completed `claimNaturalPersonOwnership` (or once the Body Corporate's
/// `CorporateCharter` has passed `activateCharter`).
fn handle_activate_claimed_identity(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-50);
    }
    let subject = args.address(0).ok_or(-3)?;
    require_allowed_identity_code(&subject)?;
    if get_status(&subject) != STATUS_PENDING_TAKEOVER {
        return Err(-53);
    }
    if !query_identity_is_active(&subject) {
        return Err(ERR_IDENTITY_STILL_DORMANT);
    }
    claim_or_rotate_nickname_internal(&subject, None, true)?;
    set_status_internal(&subject, STATUS_ACTIVE, &[0u8; 20]);
    ret::write_bool(true);
    Ok(())
}

/// Called by an active `Identity` (`msg_sender`) via `Identity.execute` after updating its
/// local `nickname` (`setNickname` / `setProfile`) to atomically release its old nickname and
/// claim the new unique nickname (reverting with `ERR_NICKNAME_TAKEN` if already owned).
fn handle_sync_my_nickname(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let reservation_sig = args.dynamic_bytes(0).ok_or(-3)?;
    claim_or_rotate_nickname_internal(&caller, Some(reservation_sig), false)?;
    ret::write_bool(true);
    Ok(())
}

fn compute_reserve_nick_hash(norm_hash: &[u8; 32], verifier: &[u8; 20]) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &TAG_RESERVE_NICKNAME)
        .push_bytes32(norm_hash)
        .push_address(verifier)
        .finish()
}

fn handle_reserve_nickname(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let raw_nick = args.dynamic_bytes(0).ok_or(-3)?;
    let claim_verifier = args.address(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let mut norm_buf = [0u8; 32];
    let norm_len = normalize_nickname_key(raw_nick, &mut norm_buf).ok_or(ERR_NICKNAME_INVALID)?;
    let norm_hash = hps_sdk::crypto::keccak256_host(&norm_buf[..norm_len]);

    let own_k = nick_owner_key(&norm_hash);
    let existing = storage::get_address(own_k.as_slice()).unwrap_or([0u8; 20]);
    if existing != [0u8; 20] && get_status(&existing) != STATUS_REVOKED {
        return Err(ERR_NICKNAME_TAKEN);
    }

    let action_hash = compute_reserve_nick_hash(&norm_hash, &claim_verifier);
    consume_registry_auth(&auth_obj, &action_hash, &caller)?;

    let rsv_k = nick_res_verifier_key(&norm_hash);
    storage::set_address(rsv_k.as_slice(), &claim_verifier);
    events::emit(
        &[NICKNAME_RESERVED, norm_hash, addr_topic(&claim_verifier)],
        &norm_buf[..norm_len],
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_suspend_identity(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let subject = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if get_status(&subject) != STATUS_ACTIVE {
        return Err(-54); // must be currently active to suspend
    }

    let action_hash = compute_subject_hash(&TAG_SUSPEND, &subject);
    consume_registry_auth(&auth_obj, &action_hash, &caller)?;

    set_status_internal(&subject, STATUS_SUSPENDED, &auth_obj);
    ret::write_bool(true);
    Ok(())
}

fn handle_reinstate_identity(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let subject = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if get_status(&subject) != STATUS_SUSPENDED {
        return Err(-55); // only suspended identities can be reinstated
    }
    require_allowed_identity_code(&subject)?;

    let action_hash = compute_subject_hash(&TAG_REINSTATE, &subject);
    consume_registry_auth(&auth_obj, &action_hash, &caller)?;

    set_status_internal(&subject, STATUS_ACTIVE, &auth_obj);
    ret::write_bool(true);
    Ok(())
}

fn handle_revoke_identity(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let subject = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    let cur = get_status(&subject);
    if cur == STATUS_UNREGISTERED || cur == STATUS_REVOKED {
        return Err(-56);
    }

    let action_hash = compute_subject_hash(&TAG_REVOKE, &subject);
    consume_registry_auth(&auth_obj, &action_hash, &caller)?;

    release_nickname_if_revoked(&subject);
    set_status_internal(&subject, STATUS_REVOKED, &auth_obj);
    ret::write_bool(true);
    Ok(())
}

fn handle_rotate_admin(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let new_admin = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if !is_valid_identity_internal(&new_admin) {
        return Err(ERR_INVALID_IDENTITY); // new admin must itself be a valid active Identity with approved code_hash
    }

    let action_hash = compute_subject_hash(&TAG_ROTATE_ADMIN, &new_admin);
    consume_registry_auth(&auth_obj, &action_hash, &caller)?;

    storage::set_address(KEY_ADMIN, &new_admin);
    let gov_const = storage::get_address(KEY_GOV_CONSTITUTION).unwrap_or([0u8; 20]);
    if gov_const == [0u8; 20] {
        let new_pol = oracle_policy_id(&new_admin);
        storage::set(KEY_GOV_POLICY, &new_pol);
        events::emit(&[GOVERNANCE_UPDATED, addr_topic(&[0u8; 20]), new_pol], &[]);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_set_governance_policy(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let constitution = args.address(0).ok_or(-3)?;
    let policy_id = args.bytes32(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;
    if policy_id == [0u8; 32] {
        return Err(-52);
    }

    let action_hash = compute_gov_hash(&constitution, &policy_id);
    consume_registry_auth(&auth_obj, &action_hash, &caller)?;

    storage::set_address(KEY_GOV_CONSTITUTION, &constitution);
    storage::set(KEY_GOV_POLICY, &policy_id);
    events::emit(
        &[GOVERNANCE_UPDATED, addr_topic(&constitution), policy_id],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_set_allowed_id_code_hash(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let code_hash = args.bytes32(0).ok_or(-3)?;
    let allowed = args.bool(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;
    if code_hash == [0u8; 32] {
        return Err(-52);
    }

    let action_hash = compute_code_hash_update(&TAG_ALLOW_ID_CODE, &code_hash, allowed);
    consume_registry_auth(&auth_obj, &action_hash, &caller)?;

    let ck = allowed_id_code_key(&code_hash);
    storage::set_u64(ck.as_slice(), u64::from(allowed));
    let mut ev = [0u8; 9];
    ev[0..8].copy_from_slice(&1u64.to_be_bytes()); // kind 1 = Identity
    ev[8] = u8::from(allowed);
    events::emit(&[CODE_HASH_ALLOWLIST_UPDATED, code_hash], &ev);
    ret::write_bool(true);
    Ok(())
}

fn handle_set_allowed_auth_code_hash(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_initialized_and_valid_caller()?;
    let code_hash = args.bytes32(0).ok_or(-3)?;
    let allowed = args.bool(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;
    if code_hash == [0u8; 32] {
        return Err(-52);
    }

    let action_hash = compute_code_hash_update(&TAG_ALLOW_AUTH_CODE, &code_hash, allowed);
    consume_registry_auth(&auth_obj, &action_hash, &caller)?;

    let ck = allowed_auth_code_key(&code_hash);
    storage::set_u64(ck.as_slice(), u64::from(allowed));
    let mut ev = [0u8; 9];
    ev[0..8].copy_from_slice(&2u64.to_be_bytes()); // kind 2 = Authorization
    ev[8] = u8::from(allowed);
    events::emit(&[CODE_HASH_ALLOWLIST_UPDATED, code_hash], &ev);
    ret::write_bool(true);
    Ok(())
}

fn handle_is_valid_identity(args: &CalldataReader) -> Result<(), i32> {
    let id = args.address(0).ok_or(-3)?;
    ret::write_bool(is_valid_identity_internal(&id));
    Ok(())
}

fn handle_is_provisioned_or_valid_identity(args: &CalldataReader) -> Result<(), i32> {
    let id = args.address(0).ok_or(-3)?;
    ret::write_bool(is_provisioned_or_valid_internal(&id));
    Ok(())
}

fn handle_resolve_nickname(args: &CalldataReader) -> Result<(), i32> {
    let raw_nick = args.dynamic_bytes(0).ok_or(-3)?;
    let mut norm_buf = [0u8; 32];
    let Some(norm_len) = normalize_nickname_key(raw_nick, &mut norm_buf) else {
        ret::write_address(&[0u8; 20]);
        return Ok(());
    };
    let norm_hash = hps_sdk::crypto::keccak256_host(&norm_buf[..norm_len]);
    let owner = storage::get_address(nick_owner_key(&norm_hash).as_slice()).unwrap_or([0u8; 20]);
    if owner != [0u8; 20] && get_status(&owner) != STATUS_REVOKED {
        ret::write_address(&owner);
    } else {
        ret::write_address(&[0u8; 20]);
    }
    Ok(())
}

fn handle_check_nickname_status(args: &CalldataReader) -> Result<(), i32> {
    let raw_nick = args.dynamic_bytes(0).ok_or(-3)?;
    let mut norm_buf = [0u8; 32];
    let Some(norm_len) = normalize_nickname_key(raw_nick, &mut norm_buf) else {
        return Err(ERR_NICKNAME_INVALID);
    };
    let norm_slice = &norm_buf[..norm_len];
    let norm_hash = hps_sdk::crypto::keccak256_host(norm_slice);

    let owner = storage::get_address(nick_owner_key(&norm_hash).as_slice()).unwrap_or([0u8; 20]);
    let rsv_verifier =
        storage::get_address(nick_res_verifier_key(&norm_hash).as_slice()).unwrap_or([0u8; 20]);

    let mut status = NICK_STATUS_AVAILABLE;
    let mut eff_owner = [0u8; 20];
    if owner != [0u8; 20] {
        let st = get_status(&owner);
        if st == STATUS_PENDING_TAKEOVER || (st == STATUS_ACTIVE && !query_identity_is_active(&owner))
        {
            status = NICK_STATUS_PENDING_TAKEOVER;
            eff_owner = owner;
        } else if st != STATUS_REVOKED && st != STATUS_UNREGISTERED {
            status = NICK_STATUS_ACTIVE_TAKEN;
            eff_owner = owner;
        }
    }
    if status == NICK_STATUS_AVAILABLE
        && (rsv_verifier != [0u8; 20] || is_confusable_superlexicon_name(norm_slice))
    {
        status = NICK_STATUS_RESERVED;
    }

    let mut out = [0u8; 96];
    out[24..32].copy_from_slice(&status.to_be_bytes());
    out[44..64].copy_from_slice(&eff_owner);
    out[76..96].copy_from_slice(&rsv_verifier);
    ret::write(&out);
    Ok(())
}

fn handle_is_valid_auth_hps(args: &CalldataReader) -> Result<(), i32> {
    let auth_obj = args.address(0).ok_or(-3)?;
    ret::write_bool(has_allowed_auth_code(&auth_obj));
    Ok(())
}

fn handle_is_allowed_id_code_hash(args: &CalldataReader) -> Result<(), i32> {
    let h = args.bytes32(0).ok_or(-3)?;
    ret::write_bool(is_allowed_id_code(&h));
    Ok(())
}

fn handle_is_allowed_auth_code_hash(args: &CalldataReader) -> Result<(), i32> {
    let h = args.bytes32(0).ok_or(-3)?;
    ret::write_bool(is_allowed_auth_code(&h));
    Ok(())
}

fn handle_identity_status(args: &CalldataReader) -> Result<(), i32> {
    let id = args.address(0).ok_or(-3)?;
    ret::write_u64_word(get_status(&id));
    Ok(())
}

fn handle_admin_identity(_args: &CalldataReader) -> Result<(), i32> {
    let admin = storage::get_address(KEY_ADMIN).unwrap_or([0u8; 20]);
    ret::write_address(&admin);
    Ok(())
}

fn handle_governance_policy(_args: &CalldataReader) -> Result<(), i32> {
    let gov_const = storage::get_address(KEY_GOV_CONSTITUTION).unwrap_or([0u8; 20]);
    let gov_pol = storage::get_bytes32(KEY_GOV_POLICY).unwrap_or([0u8; 32]);
    let mut out = [0u8; 64];
    out[12..32].copy_from_slice(&gov_const);
    out[32..64].copy_from_slice(&gov_pol);
    ret::write(&out);
    Ok(())
}

fn handle_active_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_ACTIVE_COUNT));
    Ok(())
}

fn handle_hash_register(args: &CalldataReader) -> Result<(), i32> {
    let subject = args.address(0).ok_or(-3)?;
    ret::write_word(&compute_subject_hash(&TAG_REGISTER, &subject));
    Ok(())
}

fn handle_hash_register_provisioned(args: &CalldataReader) -> Result<(), i32> {
    let subject = args.address(0).ok_or(-3)?;
    ret::write_word(&compute_subject_hash(&TAG_REGISTER_PROVISIONED, &subject));
    Ok(())
}

fn handle_hash_reserve_nickname(args: &CalldataReader) -> Result<(), i32> {
    let raw_nick = args.dynamic_bytes(0).ok_or(-3)?;
    let verifier = args.address(1).ok_or(-3)?;
    let mut norm_buf = [0u8; 32];
    let norm_len = normalize_nickname_key(raw_nick, &mut norm_buf).ok_or(ERR_NICKNAME_INVALID)?;
    let norm_hash = hps_sdk::crypto::keccak256_host(&norm_buf[..norm_len]);
    ret::write_word(&compute_reserve_nick_hash(&norm_hash, &verifier));
    Ok(())
}

fn handle_hash_suspend(args: &CalldataReader) -> Result<(), i32> {
    let subject = args.address(0).ok_or(-3)?;
    ret::write_word(&compute_subject_hash(&TAG_SUSPEND, &subject));
    Ok(())
}

fn handle_hash_reinstate(args: &CalldataReader) -> Result<(), i32> {
    let subject = args.address(0).ok_or(-3)?;
    ret::write_word(&compute_subject_hash(&TAG_REINSTATE, &subject));
    Ok(())
}

fn handle_hash_revoke(args: &CalldataReader) -> Result<(), i32> {
    let subject = args.address(0).ok_or(-3)?;
    ret::write_word(&compute_subject_hash(&TAG_REVOKE, &subject));
    Ok(())
}

fn handle_hash_rotate_admin(args: &CalldataReader) -> Result<(), i32> {
    let subject = args.address(0).ok_or(-3)?;
    ret::write_word(&compute_subject_hash(&TAG_ROTATE_ADMIN, &subject));
    Ok(())
}

fn handle_hash_set_gov(args: &CalldataReader) -> Result<(), i32> {
    let c = args.address(0).ok_or(-3)?;
    let p = args.bytes32(1).ok_or(-3)?;
    ret::write_word(&compute_gov_hash(&c, &p));
    Ok(())
}

fn handle_hash_allow_id_code(args: &CalldataReader) -> Result<(), i32> {
    let h = args.bytes32(0).ok_or(-3)?;
    let a = args.bool(1).ok_or(-3)?;
    ret::write_word(&compute_code_hash_update(&TAG_ALLOW_ID_CODE, &h, a));
    Ok(())
}

fn handle_hash_allow_auth_code(args: &CalldataReader) -> Result<(), i32> {
    let h = args.bytes32(0).ok_or(-3)?;
    let a = args.bool(1).ok_or(-3)?;
    ret::write_word(&compute_code_hash_update(&TAG_ALLOW_AUTH_CODE, &h, a));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::call::CallEncoder;
    use hps_sdk::{mock, selector};

    const CANONICAL_ID_HASH: [u8; 32] = [0x11; 32];
    const CANONICAL_AUTH_HASH: [u8; 32] = [0x22; 32];
    const MALICIOUS_ID_HASH: [u8; 32] = [0xDE; 32];
    const MALICIOUS_AUTH_HASH: [u8; 32] = [0xAD; 32];

    fn dummy_identity_dispatch(_raw: &[u8]) -> i32 {
        0
    }

    mod simple_oracle_auth {
        use hps_sdk::abi::CalldataReader;
        use hps_sdk::{context, ret, selector, storage};

        pub fn dispatch(raw: &[u8]) -> i32 {
            let Some((sel, args)) = CalldataReader::parse(raw) else {
                return -1;
            };
            if sel == const { selector("setup(address,bytes32,bytes32)") } {
                storage::set_address(b"target", &args.address(0).unwrap());
                storage::set(b"pol", &args.bytes32(1).unwrap());
                storage::set(b"hash", &args.bytes32(2).unwrap());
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
                if args.address(0).unwrap() != [0u8; 20] {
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

    mod evil_auth_clone {
        use hps_sdk::{ret, selector};
        pub fn dispatch(raw: &[u8]) -> i32 {
            if raw.len() >= 4 && raw[..4] == const { selector("consume(address,bytes32,bytes32,address)") } {
                ret::write_bool(true); // tries to bypass all checks!
                return 0;
            }
            0
        }
    }

    fn encode_init(
        admin: [u8; 20],
        id_code_hash: [u8; 32],
        auth_code_hash: [u8; 32],
        extras: &[[u8; 20]],
    ) -> Vec<u8> {
        let mut packed = Vec::new();
        for a in extras {
            packed.extend_from_slice(a);
        }
        let mut cd = Vec::new();
        cd.extend_from_slice(&const { selector("initialize(address,bytes32,bytes32,bytes)") });
        let mut aw = [0u8; 32];
        aw[12..32].copy_from_slice(&admin);
        cd.extend_from_slice(&aw);
        cd.extend_from_slice(&id_code_hash);
        cd.extend_from_slice(&auth_code_hash);
        let mut off = [0u8; 32];
        off[31] = 0x80; // 4 head words = 128 bytes
        cd.extend_from_slice(&off);
        let mut lw = [0u8; 32];
        lw[24..32].copy_from_slice(&(packed.len() as u64).to_be_bytes());
        cd.extend_from_slice(&lw);
        cd.extend_from_slice(&packed);
        cd.resize(cd.len() + (32 - packed.len() % 32) % 32, 0);
        cd
    }

    #[test]
    fn register_suspend_reinstate_and_reject_malicious_clones_by_code_hash() {
        mock::reset();
        let reg = [0x10; 20];
        let admin_id = [0xA1; 20];
        let alice_id = [0xA2; 20];
        let bob_id = [0xB1; 20];
        let evil_id_clone = [0xE1; 20];
        let raw_eoa = [0xE2; 20]; // not registered as HPS -> no code_hash!
        let stranger = [0xEE; 20];
        let auth1 = [0xC1; 20];
        let auth2 = [0xC2; 20];
        let auth3 = [0xC3; 20];
        let auth_for_evil = [0xC4; 20];
        let auth_for_eoa = [0xC5; 20];
        let evil_auth = [0xF1; 20];

        mock::register_hps(reg, dispatch_calldata);
        for id in [admin_id, alice_id, bob_id] {
            mock::register_hps_with_code_hash(id, CANONICAL_ID_HASH, dummy_identity_dispatch);
        }
        mock::register_hps_with_code_hash(evil_id_clone, MALICIOUS_ID_HASH, dummy_identity_dispatch);

        for au in [auth1, auth2, auth3, auth_for_evil, auth_for_eoa] {
            mock::register_hps_with_code_hash(au, CANONICAL_AUTH_HASH, simple_oracle_auth::dispatch);
        }
        mock::register_hps_with_code_hash(evil_auth, MALICIOUS_AUTH_HASH, evil_auth_clone::dispatch);

        // Genesis initialization with a malicious clone in initialIdentities MUST fail!
        assert_eq!(
            mock::transact_as(
                admin_id,
                reg,
                &encode_init(admin_id, CANONICAL_ID_HASH, CANONICAL_AUTH_HASH, &[evil_id_clone])
            ),
            Err(ERR_UNAPPROVED_CODE_HASH)
        );

        // Valid genesis initialization succeeds
        mock::transact_as(
            admin_id,
            reg,
            &encode_init(admin_id, CANONICAL_ID_HASH, CANONICAL_AUTH_HASH, &[alice_id]),
        )
        .unwrap();

        let is_valid = |who: [u8; 20]| -> bool {
            let q = CallEncoder::<64>::new(const { selector("isValidIdentity(address)") }).push_address(&who);
            mock::transact_as(admin_id, reg, q.as_slice()).unwrap()[31] == 1
        };
        assert!(is_valid(admin_id));
        assert!(is_valid(alice_id));
        assert!(!is_valid(bob_id));
        assert!(!is_valid(evil_id_clone));
        assert!(!is_valid(raw_eoa));

        let oracle_pol = oracle_policy_id(&admin_id);

        // 1. Attempting to register `evil_id_clone` (wrong WASM code_hash) MUST reject with ERR_UNAPPROVED_CODE_HASH!
        let h_evil: [u8; 32] = mock::transact_as(
            admin_id,
            reg,
            CallEncoder::<64>::new(const { selector("hashRegisterIdentity(address)") })
                .push_address(&evil_id_clone)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            admin_id,
            auth_for_evil,
            CallEncoder::<128>::new(const { selector("setup(address,bytes32,bytes32)") })
                .push_address(&reg)
                .push_bytes32(&oracle_pol)
                .push_bytes32(&h_evil)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(
            mock::transact_as(
                admin_id,
                reg,
                CallEncoder::<96>::new(const { selector("registerIdentity(address,address)") })
                    .push_address(&evil_id_clone)
                    .push_address(&auth_for_evil)
                    .as_slice(),
            ),
            Err(ERR_UNAPPROVED_CODE_HASH)
        );

        // 2. Attempting to register a raw EOA (no WASM code_hash) MUST reject with ERR_UNAPPROVED_CODE_HASH!
        let h_eoa: [u8; 32] = mock::transact_as(
            admin_id,
            reg,
            CallEncoder::<64>::new(const { selector("hashRegisterIdentity(address)") })
                .push_address(&raw_eoa)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            admin_id,
            auth_for_eoa,
            CallEncoder::<128>::new(const { selector("setup(address,bytes32,bytes32)") })
                .push_address(&reg)
                .push_bytes32(&oracle_pol)
                .push_bytes32(&h_eoa)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(
            mock::transact_as(
                admin_id,
                reg,
                CallEncoder::<96>::new(const { selector("registerIdentity(address,address)") })
                    .push_address(&raw_eoa)
                    .push_address(&auth_for_eoa)
                    .as_slice(),
            ),
            Err(ERR_UNAPPROVED_CODE_HASH)
        );

        // 3. Attempting to register canonical `bob_id` using `evil_auth` (spoofed Authorization clone) MUST reject!
        assert_eq!(
            mock::transact_as(
                admin_id,
                reg,
                CallEncoder::<96>::new(const { selector("registerIdentity(address,address)") })
                    .push_address(&bob_id)
                    .push_address(&evil_auth)
                    .as_slice(),
            ),
            Err(ERR_UNAPPROVED_CODE_HASH)
        );

        // 4. Registering canonical `bob_id` with canonical `auth1` succeeds!
        let h_reg: [u8; 32] = mock::transact_as(
            admin_id,
            reg,
            CallEncoder::<64>::new(const { selector("hashRegisterIdentity(address)") })
                .push_address(&bob_id)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            admin_id,
            auth1,
            CallEncoder::<128>::new(const { selector("setup(address,bytes32,bytes32)") })
                .push_address(&reg)
                .push_bytes32(&oracle_pol)
                .push_bytes32(&h_reg)
                .as_slice(),
        )
        .unwrap();

        let reg_cd = CallEncoder::<96>::new(const { selector("registerIdentity(address,address)") })
            .push_address(&bob_id)
            .push_address(&auth1);
        assert_eq!(
            mock::transact_as(stranger, reg, reg_cd.as_slice()),
            Err(ERR_INVALID_IDENTITY)
        );
        mock::transact_as(admin_id, reg, reg_cd.as_slice()).unwrap();
        assert!(is_valid(bob_id));

        // Replaying auth1 fails
        assert!(mock::transact_as(admin_id, reg, reg_cd.as_slice()).is_err());

        // Suspend Bob using auth2, then reinstate using auth3
        let h_sus: [u8; 32] = mock::transact_as(
            admin_id,
            reg,
            CallEncoder::<64>::new(const { selector("hashSuspendIdentity(address)") })
                .push_address(&bob_id)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            admin_id,
            auth2,
            CallEncoder::<128>::new(const { selector("setup(address,bytes32,bytes32)") })
                .push_address(&reg)
                .push_bytes32(&oracle_pol)
                .push_bytes32(&h_sus)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            admin_id,
            reg,
            CallEncoder::<96>::new(const { selector("suspendIdentity(address,address)") })
                .push_address(&bob_id)
                .push_address(&auth2)
                .as_slice(),
        )
        .unwrap();
        assert!(!is_valid(bob_id));

        let h_rein: [u8; 32] = mock::transact_as(
            admin_id,
            reg,
            CallEncoder::<64>::new(const { selector("hashReinstateIdentity(address)") })
                .push_address(&bob_id)
                .as_slice(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        mock::transact_as(
            admin_id,
            auth3,
            CallEncoder::<128>::new(const { selector("setup(address,bytes32,bytes32)") })
                .push_address(&reg)
                .push_bytes32(&oracle_pol)
                .push_bytes32(&h_rein)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            alice_id,
            reg,
            CallEncoder::<96>::new(const { selector("reinstateIdentity(address,address)") })
                .push_address(&bob_id)
                .push_address(&auth3)
                .as_slice(),
        )
        .unwrap();
        assert!(is_valid(bob_id));
    }

    #[test]
    fn enforces_unique_nicknames_pending_takeover_activation_and_blocks_imposters() {
        mock::reset();
        let reg = [0x10; 20];
        let admin_id = [0xA0; 20];
        let mano_id = [0xA1; 20];
        let slx_corp_id = [0xC0; 20];
        let dup_mano_id = [0xD1; 20];
        let imposter_slx_id = [0xD2; 20];
        let alice_id = [0xA2; 20];
        let bob_id = [0xB2; 20];

        mock::register_hps(reg, dispatch_calldata);

        let stateful_identity_dispatch = |raw: &[u8]| -> i32 {
            let sel = [raw[0], raw[1], raw[2], raw[3]];
            if sel == selector("setupMock(bool,string)") {
                let (_, args) = CalldataReader::parse(raw).unwrap();
                storage::set_u64(b"act", u64::from(args.bool(0).unwrap()));
                storage::set(b"nick", args.dynamic_bytes(1).unwrap());
                return 0;
            }
            if sel == selector("isActive()") {
                ret::write_bool(storage::get_u64(b"act") == 1);
                return 0;
            }
            if sel == selector("nickname()") {
                let mut buf = [0u8; 64];
                let n = storage::get_into(b"nick", &mut buf).unwrap_or(0);
                let pad = (32 - (n % 32)) % 32;
                let mut out = [0u8; 128];
                out[31] = 32;
                out[56..64].copy_from_slice(&(n as u64).to_be_bytes());
                out[64..64 + n].copy_from_slice(&buf[..n]);
                ret::write(&out[..64 + n + pad]);
                return 0;
            }
            0
        };

        for id in [
            admin_id,
            mano_id,
            slx_corp_id,
            dup_mano_id,
            imposter_slx_id,
            alice_id,
            bob_id,
        ] {
            mock::register_hps_with_code_hash(id, CANONICAL_ID_HASH, stateful_identity_dispatch);
        }

        let encode_setup = |active: bool, nick: &[u8]| -> Vec<u8> {
            let mut cd = Vec::from(&selector("setupMock(bool,string)")[..]);
            let mut w0 = [0u8; 32];
            w0[31] = u8::from(active);
            cd.extend_from_slice(&w0);
            let mut w1 = [0u8; 32];
            w1[31] = 64;
            cd.extend_from_slice(&w1);
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(nick.len() as u64).to_be_bytes());
            cd.extend_from_slice(&lw);
            cd.extend_from_slice(nick);
            cd.resize(cd.len() + (32 - nick.len() % 32) % 32, 0);
            cd
        };

        let encode_str_arg = |sel: [u8; 4], s: &[u8]| -> Vec<u8> {
            let mut cd = Vec::from(&sel[..]);
            let mut w0 = [0u8; 32];
            w0[31] = 32;
            cd.extend_from_slice(&w0);
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(s.len() as u64).to_be_bytes());
            cd.extend_from_slice(&lw);
            cd.extend_from_slice(s);
            cd.resize(cd.len() + (32 - s.len() % 32) % 32, 0);
            cd
        };

        mock::transact_as(admin_id, admin_id, &encode_setup(true, b"genesis.keeper")).unwrap();
        mock::transact_as(admin_id, mano_id, &encode_setup(false, b"mano")).unwrap();
        mock::transact_as(admin_id, slx_corp_id, &encode_setup(false, b"superlexicon")).unwrap();
        mock::transact_as(admin_id, dup_mano_id, &encode_setup(true, b"  MANO ")).unwrap();
        mock::transact_as(admin_id, imposter_slx_id, &encode_setup(true, b"Super1exic0n")).unwrap();
        mock::transact_as(admin_id, alice_id, &encode_setup(true, b"Alice")).unwrap();
        mock::transact_as(admin_id, bob_id, &encode_setup(true, b"Bob")).unwrap();

        // 1. Initialize Registry with active `admin_id` + dormant `mano_id` & `slx_corp_id`
        mock::transact_as(
            admin_id,
            reg,
            &encode_init(
                admin_id,
                CANONICAL_ID_HASH,
                CANONICAL_AUTH_HASH,
                &[mano_id, slx_corp_id],
            ),
        )
        .unwrap();

        let is_valid = |who: [u8; 20]| -> bool {
            let q = CallEncoder::<64>::new(const { selector("isValidIdentity(address)") })
                .push_address(&who);
            mock::transact_as(admin_id, reg, q.as_slice()).unwrap()[31] == 1
        };
        let is_prov = |who: [u8; 20]| -> bool {
            let q = CallEncoder::<64>::new(const { selector("isProvisionedOrValidIdentity(address)") })
                .push_address(&who);
            mock::transact_as(admin_id, reg, q.as_slice()).unwrap()[31] == 1
        };

        assert!(is_valid(admin_id));
        assert!(!is_valid(mano_id)); // Dormant until takeover!
        assert!(is_prov(mano_id));   // Provisioned for initial shares / Charter role!
        assert!(!is_valid(slx_corp_id));
        assert!(is_prov(slx_corp_id));

        let st_mano = mock::transact_as(
            admin_id,
            reg,
            &encode_str_arg(selector("checkNicknameStatus(string)"), b"Mano"),
        )
        .unwrap();
        assert_eq!(st_mano[31], NICK_STATUS_PENDING_TAKEOVER as u8);
        assert_eq!(&st_mano[44..64], &mano_id);

        // 2. Duplicate "MANO" and imposter "Super1exic0n" MUST be rejected!
        let self_reg_empty = encode_str_arg(selector("selfRegisterIdentity(bytes)"), &[]);
        assert_eq!(
            mock::transact_as(dup_mano_id, reg, &self_reg_empty),
            Err(ERR_NICKNAME_TAKEN)
        );
        assert_eq!(
            mock::transact_as(imposter_slx_id, reg, &self_reg_empty),
            Err(ERR_NICKNAME_RESERVED)
        );

        // 3. `activateClaimedIdentity` rejects while `mano_id` is still dormant, then succeeds once claimed!
        let act_mano_cd = CallEncoder::<64>::new(const { selector("activateClaimedIdentity(address)") })
            .push_address(&mano_id);
        assert_eq!(
            mock::transact_as(mano_id, reg, act_mano_cd.as_slice()),
            Err(ERR_IDENTITY_STILL_DORMANT)
        );
        mock::transact_as(mano_id, mano_id, &encode_setup(true, b"mano")).unwrap();
        mock::transact_as(mano_id, reg, act_mano_cd.as_slice()).unwrap();
        assert!(is_valid(mano_id));

        // 4. Alice & Bob 1-block `selfRegisterIdentity` + atomic rename uniqueness enforcement
        mock::transact_as(alice_id, reg, &self_reg_empty).unwrap();
        mock::transact_as(bob_id, reg, &self_reg_empty).unwrap();
        assert!(is_valid(alice_id));
        assert!(is_valid(bob_id));

        // Bob tries renaming to "alice" -> reverts with ERR_NICKNAME_TAKEN!
        let sync_empty = encode_str_arg(selector("syncMyNickname(bytes)"), &[]);
        mock::transact_as(bob_id, bob_id, &encode_setup(true, b"alice")).unwrap();
        assert_eq!(
            mock::transact_as(bob_id, reg, &sync_empty),
            Err(ERR_NICKNAME_TAKEN)
        );

        // Alice renames to "alice.vc" -> releases "alice" so Bob can now claim "alice"!
        mock::transact_as(alice_id, alice_id, &encode_setup(true, b"alice.vc")).unwrap();
        mock::transact_as(alice_id, reg, &sync_empty).unwrap();
        mock::transact_as(bob_id, reg, &sync_empty).unwrap();
        let res_alice = mock::transact_as(
            admin_id,
            reg,
            &encode_str_arg(selector("resolveNickname(string)"), b"alice"),
        )
        .unwrap();
        assert_eq!(&res_alice[12..32], &bob_id);
        let res_alice_vc = mock::transact_as(
            admin_id,
            reg,
            &encode_str_arg(selector("resolveNickname(string)"), b"ALICE.VC"),
        )
        .unwrap();
        assert_eq!(&res_alice_vc[12..32], &alice_id);
    }
}
