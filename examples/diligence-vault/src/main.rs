//! Post-Quantum E2EE Personal & Corporate File, Archive & Due Diligence Vault (`diligence-vault` v3).
//!
//! Supports both Natural-Person Personal Vaults (`initialize` / `initializePersonal`) and
//! Body-Corporate Data Rooms governed by a `CorporateCharter` (`initializeWithCharter` / `initializeCorporate`),
//! with ZERO file or archive bytes ever stored on-chain or transmitted over the consensus radio:
//!  1. **Root Deck (`itemId = 0`) + Multi-Item Encrypted File/Archive Catalog (`itemId >= 1`):**
//!     Each published `.slxvault` file or multi-file ZIP archive anchors only its 32-byte
//!     `ciphertextMerkleRoot`, `16 KiB` chunk layout (`chunkSize`, `chunkCount`, `totalPlainBytes`),
//!     optional off-chain URI hint, and a 60-byte `adminWrappedItemCek` on-chain.
//!  2. **Encrypted Request Inbox:** Any deployed `Identity` contract calls `requestAccess(bytes)`
//!     or `requestItemAccess(itemId, bytes)` with contact/request JSON E2EE-encrypted to `inboxPub`
//!     (`ML-KEM-1024 + X25519`), so observers never see requester names, emails, or notes in plaintext.
//!  3. **1-Click Per-User Grant, Expiry & Instant Revocation:** Admins call `grantAccess` or
//!     `grantItemAccess(itemId, viewer, sealedItemCek, expiresAtUnix)` wrapping that specific item's
//!     independent 256-bit `AES-256-GCM` `itemCek` strictly to `viewer`'s `Identity` public key.
//!     `revokeItemAccess` / `rejectItemRequest` immediately wipes `sealedItemCek` on-chain, and
//!     `canReadItem(itemId, viewer, nowUnix)` provides an `O(1)` authorization gate for future
//!     Dual-Radio (`Radio 2`) off-consensus chunk seeders.
//!  4. **One-Time Self-Wiping Admin Bootstrap:** Supports `claimBootstrapAdmin(sig65, newAdminSeal)`
//!     bound to `(self_address, caller_identity, keccak256(newAdminSeal))`, permanently wiping
//!     the bootstrap ciphertext from storage on first claim.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::crypto::{keccak256_host, verify_secp256k1_eoa};
use hps_sdk::governance::is_active_charter_director_or_officer;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const STATUS_NONE: u8 = 0;
pub const STATUS_PENDING: u8 = 1;
pub const STATUS_GRANTED: u8 = 2;
pub const STATUS_REJECTED: u8 = 3;
pub const STATUS_REVOKED: u8 = 4;

const MAX_ADMINS: usize = 8;
const MAX_INBOX_PUB_LEN: usize = 1728;
const MAX_SEAL_LEN: usize = 2048;
const MAX_REQ_CT_LEN: usize = 2304;
const MAX_BOOT_CT_LEN: usize = 256;
const MAX_VAULT_TITLE_LEN: usize = 128;
const MAX_ITEM_TITLE_LEN: usize = 128;
const MAX_ITEM_KIND_LEN: usize = 64;
const MAX_ITEM_URI_LEN: usize = 256;
const MAX_ADMIN_WRAP_LEN: usize = 96;
const MAX_LIST_LIMIT: u64 = 16;
const MAX_ITEMS_LIMIT: u64 = 8;

const META_OUT_CAP: usize = 114
    + MAX_INBOX_PUB_LEN
    + MAX_SEAL_LEN
    + MAX_SEAL_LEN
    + MAX_BOOT_CT_LEN
    + MAX_VAULT_TITLE_LEN;
const LIST_ITEM_MAX: usize = 55 + MAX_REQ_CT_LEN;
const LIST_OUT_CAP: usize = 16 + (MAX_LIST_LIMIT as usize) * LIST_ITEM_MAX;

const ITEM_WIRE_FIXED_LEN: usize = 156;
const ITEM_WIRE_MAX_LEN: usize = ITEM_WIRE_FIXED_LEN
    + MAX_ITEM_TITLE_LEN
    + MAX_ITEM_KIND_LEN
    + MAX_ITEM_URI_LEN
    + MAX_ADMIN_WRAP_LEN
    + MAX_SEAL_LEN;
const ITEMS_OUT_CAP: usize = 16 + (MAX_ITEMS_LIMIT as usize) * ITEM_WIRE_MAX_LEN;

const KEY_INIT: &[u8] = b"dv:init";
const KEY_SOVEREIGN_CHARTER: &[u8] = b"dv:sov_chr";
const KEY_OWNER_IDENTITY: &[u8] = b"dv:owner_id";
const KEY_VAULT_TITLE: &[u8] = b"dv:title";
const KEY_CEK_EPOCH: &[u8] = b"dv:epoch";
const KEY_INBOX_PUB: &[u8] = b"dv:inbox_pub";
const KEY_ADMIN_LIST: &[u8] = b"dv:admins";
const KEY_BOOT_VERIFIER: &[u8] = b"dv:boot_ver";
const KEY_BOOT_CT: &[u8] = b"dv:boot_ct";
const KEY_BOOT_CLAIMED: &[u8] = b"dv:boot_done";
const KEY_REQ_TOTAL: &[u8] = b"dv:req_total";
const KEY_ITEM_COUNT: &[u8] = b"dv:item_cnt";

const EV_INITIALIZED: [u8; 32] = event_topic("DiligenceVaultInitialized(address,uint64)");
const EV_ADMIN_ADDED: [u8; 32] = event_topic("DiligenceAdminAdded(address,address)");
const EV_ADMIN_REMOVED: [u8; 32] = event_topic("DiligenceAdminRemoved(address,address)");
const EV_ACCESS_REQUESTED: [u8; 32] = event_topic("DiligenceAccessRequested(address,uint64,uint64)");
const EV_ACCESS_GRANTED: [u8; 32] =
    event_topic("DiligenceAccessGranted(address,address,uint64,uint64)");
const EV_ACCESS_REVOKED: [u8; 32] = event_topic("DiligenceAccessRevoked(address,address,uint64)");
const EV_ITEM_PUBLISHED: [u8; 32] =
    event_topic("VaultItemPublished(uint64,address,bytes32,uint64,uint64)");
const EV_ITEM_UPDATED: [u8; 32] =
    event_topic("VaultItemUpdated(uint64,address,bytes32,uint64,bool)");
const EV_ITEM_ACCESS_REQUESTED: [u8; 32] =
    event_topic("VaultItemAccessRequested(uint64,address,uint64,uint64)");
const EV_ITEM_ACCESS_GRANTED: [u8; 32] =
    event_topic("VaultItemAccessGranted(uint64,address,address,uint64,uint64)");
const EV_ITEM_ACCESS_REVOKED: [u8; 32] =
    event_topic("VaultItemAccessRevoked(uint64,address,address,uint64)");

hps_entry! {
    "initialize(address,bytes,bytes,address,bytes)"            => handle_initialize,
    "initializeWithCharter(address,bytes,address,bytes)"       => handle_initialize_with_charter,
    "initializePersonal(address,string,bytes,bytes)"           => handle_initialize_personal,
    "initializeCorporate(address,address,string,bytes,bytes)"  => handle_initialize_corporate,
    "claimBootstrapAdmin(bytes,bytes)"                         => handle_claim_bootstrap_admin,
    "sealKeysForCharterAdmin(address,bytes)"                   => handle_seal_keys_for_charter_admin,
    "addAdmin(address,bytes)"                                  => handle_add_admin,
    "removeAdmin(address)"                                     => handle_remove_admin,
    "setVaultTitle(string)"                                    => handle_set_vault_title,
    "vaultTitle()"                                             => handle_vault_title,
    "requestAccess(bytes)"                                     => handle_request_access,
    "grantAccess(address,bytes,uint64)"                        => handle_grant_access,
    "revokeAccess(address)"                                    => handle_revoke_access,
    "rejectRequest(address)"                                   => handle_reject_request,
    "rotateVaultConfig(uint64,bytes,address,bytes)"            => handle_rotate_vault_config,
    "publishItem(string,string,uint64,uint64,uint64,bytes32,string,bytes)" => handle_publish_item,
    "updateItem(uint64,string,string,uint64,uint64,uint64,bytes32,string,bytes,bool)" => handle_update_item,
    "requestItemAccess(uint64,bytes)"                          => handle_request_item_access,
    "grantItemAccess(uint64,address,bytes,uint64)"             => handle_grant_item_access,
    "revokeItemAccess(uint64,address)"                         => handle_revoke_item_access,
    "rejectItemRequest(uint64,address)"                        => handle_reject_item_request,
    "itemCount()"                                              => handle_item_count,
    "getItem(uint64,address)"                                  => handle_get_item,
    "listItems(uint64,uint64,address)"                         => handle_list_items,
    "listItemRequests(uint64,uint64,uint64)"                   => handle_list_item_requests,
    "canReadItem(uint64,address,uint64)"                       => handle_can_read_item,
    "sovereignCharter()"                                       => handle_sovereign_charter,
    "getVaultMeta(address)"                                    => handle_get_vault_meta,
    "listRequests(uint64,uint64)"                              => handle_list_requests,
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

fn require_deployed_identity(addr: &[u8; 20]) -> Result<(), i32> {
    if *addr == [0u8; 20] {
        return Err(-10);
    }
    let ch = context::code_hash_of(addr).ok_or(-10)?;
    if ch == [0u8; 32] {
        return Err(-10);
    }
    Ok(())
}

fn admin_seal_key(addr: &[u8; 20]) -> KeyBuilder<40> {
    KeyBuilder::<40>::new().push(b"dv:aseal:").push(addr)
}

fn req_idx_plus1_key(addr: &[u8; 20]) -> KeyBuilder<40> {
    KeyBuilder::<40>::new().push(b"dv:ridx:").push(addr)
}

fn req_addr_by_idx_key(idx: u64) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"dv:raddr:").push_u64_be(idx)
}

fn user_state_key(addr: &[u8; 20]) -> KeyBuilder<40> {
    KeyBuilder::<40>::new().push(b"dv:ust:").push(addr)
}

fn user_req_meta_key(addr: &[u8; 20]) -> KeyBuilder<40> {
    KeyBuilder::<40>::new().push(b"dv:rmeta:").push(addr)
}

fn user_grant_seal_key(addr: &[u8; 20]) -> KeyBuilder<40> {
    KeyBuilder::<40>::new().push(b"dv:gseal:").push(addr)
}

#[derive(Clone, Copy, Default)]
struct UserState {
    status: u8,
    grant_epoch: u64,
    expires_at_unix: u64,
    req_block: u64,
    grant_block: u64,
}

impl UserState {
    fn encode(&self) -> [u8; 33] {
        let mut b = [0u8; 33];
        b[0] = self.status;
        b[1..9].copy_from_slice(&self.grant_epoch.to_be_bytes());
        b[9..17].copy_from_slice(&self.expires_at_unix.to_be_bytes());
        b[17..25].copy_from_slice(&self.req_block.to_be_bytes());
        b[25..33].copy_from_slice(&self.grant_block.to_be_bytes());
        b
    }

    fn decode(raw: &[u8]) -> Self {
        if raw.len() < 33 {
            return Self::default();
        }
        let rd = |off: usize| -> u64 {
            let mut a = [0u8; 8];
            a.copy_from_slice(&raw[off..off + 8]);
            u64::from_be_bytes(a)
        };
        Self {
            status: raw[0],
            grant_epoch: rd(1),
            expires_at_unix: rd(9),
            req_block: rd(17),
            grant_block: rd(25),
        }
    }
}

fn load_user_state(addr: &[u8; 20]) -> UserState {
    let k = user_state_key(addr);
    let mut buf = [0u8; 33];
    let n = storage::get_into(k.as_slice(), &mut buf).unwrap_or(0);
    UserState::decode(&buf[..n.min(33)])
}

fn save_user_state(addr: &[u8; 20], st: &UserState) {
    let k = user_state_key(addr);
    storage::set(k.as_slice(), &st.encode());
}

fn load_admins(out: &mut [[u8; 20]; MAX_ADMINS]) -> usize {
    let mut raw = [0u8; 1 + MAX_ADMINS * 20];
    let n = storage::get_into(KEY_ADMIN_LIST, &mut raw).unwrap_or(0);
    if n == 0 {
        return 0;
    }
    let cnt = (raw[0] as usize).min(MAX_ADMINS);
    if n < 1 + cnt * 20 {
        return 0;
    }
    for i in 0..cnt {
        out[i].copy_from_slice(&raw[1 + i * 20..1 + (i + 1) * 20]);
    }
    cnt
}

fn save_admins(admins: &[[u8; 20]; MAX_ADMINS], count: usize) {
    let cnt = count.min(MAX_ADMINS);
    let mut raw = [0u8; 1 + MAX_ADMINS * 20];
    raw[0] = cnt as u8;
    for i in 0..cnt {
        raw[1 + i * 20..1 + (i + 1) * 20].copy_from_slice(&admins[i]);
    }
    storage::set(KEY_ADMIN_LIST, &raw[..1 + cnt * 20]);
}

fn is_charter_associated_admin(addr: &[u8; 20]) -> bool {
    if *addr == [0u8; 20] {
        return false;
    }
    let sov_chr = storage::get_address(KEY_SOVEREIGN_CHARTER).unwrap_or([0u8; 20]);
    if sov_chr == [0u8; 20] {
        return false;
    }
    let act_cd = CallEncoder::<16>::new(const { selector("isActive()") });
    if !matches!(call::static_call_bool(&sov_chr, act_cd.as_slice()), Ok(true)) {
        return false;
    }
    // Check if `addr` is the CorporateCharter's own `BODY_CORPORATE` `Identity` (`corporateIdentity()`)
    let cid_cd = CallEncoder::<16>::new(const { selector("corporateIdentity()") });
    if let Ok(raw) = call::static_call_raw(&sov_chr, cid_cd.as_slice()) {
        if raw.len() >= 32 && &raw[12..32] == addr {
            return true;
        }
    }
    // Or an active consented Director / appointed Executive Officer (`ROLE_CEO`, `ROLE_COO`, `ROLE_CTO`, `ROLE_DATA_ROOM_ADMIN`)
    is_active_charter_director_or_officer(&sov_chr, addr, false)
}

fn is_admin(addr: &[u8; 20]) -> bool {
    if *addr == [0u8; 20] {
        return false;
    }
    if is_charter_associated_admin(addr) {
        return true;
    }
    let mut admins = [[0u8; 20]; MAX_ADMINS];
    let cnt = load_admins(&mut admins);
    let mut i = 0;
    while i < cnt {
        if admins[i] == *addr {
            return true;
        }
        i += 1;
    }
    false
}

fn upsert_admin_entry(addr: &[u8; 20], seal: &[u8]) -> Result<(), i32> {
    if seal.is_empty() || seal.len() > MAX_SEAL_LEN {
        return Err(-14);
    }
    let mut admins = [[0u8; 20]; MAX_ADMINS];
    let mut cnt = load_admins(&mut admins);
    let mut found = false;
    let mut i = 0;
    while i < cnt {
        if admins[i] == *addr {
            found = true;
            break;
        }
        i += 1;
    }
    if !found {
        if cnt >= MAX_ADMINS {
            return Err(-15);
        }
        admins[cnt] = *addr;
        cnt += 1;
        save_admins(&admins, cnt);
    }
    let sk = admin_seal_key(addr);
    storage::set(sk.as_slice(), seal);
    Ok(())
}

fn require_admin_caller() -> Result<[u8; 20], i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    let caller = context::msg_sender();
    if !is_admin(&caller) {
        return Err(-12);
    }
    Ok(caller)
}

fn ensure_indexed_requester(addr: &[u8; 20]) -> u64 {
    let ik = req_idx_plus1_key(addr);
    let existing = storage::get_u64(ik.as_slice());
    if existing > 0 {
        return existing - 1;
    }
    let idx = storage::get_u64(KEY_REQ_TOTAL);
    storage::set_u64(KEY_REQ_TOTAL, idx + 1);
    storage::set_u64(ik.as_slice(), idx + 1);
    let ak = req_addr_by_idx_key(idx);
    storage::set(ak.as_slice(), addr);
    idx
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(-13);
    }
    let init_admin = args.address(0).ok_or(-1)?;
    let init_seal = args.dynamic_bytes(1).ok_or(-1)?;
    let inbox_pub = args.dynamic_bytes(2).ok_or(-1)?;
    let boot_verifier = args.address(3).ok_or(-1)?;
    let boot_ct = args.dynamic_bytes(4).ok_or(-1)?;

    require_deployed_identity(&init_admin)?;
    if inbox_pub.len() < 64 || inbox_pub.len() > MAX_INBOX_PUB_LEN {
        return Err(-16);
    }
    if boot_ct.len() > MAX_BOOT_CT_LEN {
        return Err(-17);
    }

    storage::set_u64(KEY_INIT, 1);
    storage::set_u64(KEY_CEK_EPOCH, 1);
    storage::set(KEY_INBOX_PUB, inbox_pub);
    upsert_admin_entry(&init_admin, init_seal)?;

    if boot_verifier != [0u8; 20] && !boot_ct.is_empty() {
        storage::set(KEY_BOOT_VERIFIER, &boot_verifier);
        storage::set(KEY_BOOT_CT, boot_ct);
        storage::set_u64(KEY_BOOT_CLAIMED, 0);
    } else {
        storage::set_u64(KEY_BOOT_CLAIMED, 1);
    }

    events::emit(
        &[EV_INITIALIZED, addr_topic(&init_admin)],
        &1u64.to_be_bytes(),
    );
    ret::write_u64_word(1);
    Ok(())
}

/// Constitutional initializer binding Admin authority directly to `sovereignCharter`
/// (`Superlexicon Pte. Ltd.` `CorporateCharter` — its active Directors, `ROLE_CEO`, `ROLE_COO`,
/// `ROLE_CTO`, `ROLE_DATA_ROOM_ADMIN`, and `corporateIdentity()`), with zero temporary custodian EOA.
fn handle_initialize_with_charter(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(-13);
    }
    let sov_charter = args.address(0).ok_or(-1)?;
    let inbox_pub = args.dynamic_bytes(1).ok_or(-1)?;
    let boot_verifier = args.address(2).ok_or(-1)?;
    let boot_ct = args.dynamic_bytes(3).ok_or(-1)?;

    require_deployed_identity(&sov_charter)?;
    if inbox_pub.len() < 64 || inbox_pub.len() > MAX_INBOX_PUB_LEN {
        return Err(-16);
    }
    if boot_verifier == [0u8; 20] || boot_ct.is_empty() || boot_ct.len() > MAX_BOOT_CT_LEN {
        return Err(-17);
    }

    storage::set_u64(KEY_INIT, 1);
    storage::set_address(KEY_SOVEREIGN_CHARTER, &sov_charter);
    storage::set_u64(KEY_CEK_EPOCH, 1);
    storage::set(KEY_INBOX_PUB, inbox_pub);
    storage::set(KEY_BOOT_VERIFIER, &boot_verifier);
    storage::set(KEY_BOOT_CT, boot_ct);
    storage::set_u64(KEY_BOOT_CLAIMED, 0);

    events::emit(
        &[EV_INITIALIZED, addr_topic(&sov_charter)],
        &1u64.to_be_bytes(),
    );
    ret::write_u64_word(1);
    Ok(())
}

fn handle_claim_bootstrap_admin(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    if storage::get_u64(KEY_BOOT_CLAIMED) != 0 {
        return Err(-20);
    }
    let caller = context::msg_sender();
    require_deployed_identity(&caller)?;

    // When bound to a Sovereign CorporateCharter (`Superlexicon Pte. Ltd.`), the Charter MUST
    // already be ratified (`isActive() == true`) and `caller` MUST be an active Charter Director,
    // C-suite Officer (`CEO`, `COO`, `CTO`, `DATA_ROOM_ADMIN`), or `corporateIdentity()`!
    let sov_chr = storage::get_address(KEY_SOVEREIGN_CHARTER).unwrap_or([0u8; 20]);
    if sov_chr != [0u8; 20] && !is_charter_associated_admin(&caller) {
        return Err(-26);
    }

    let sig_slice = args.dynamic_bytes(0).ok_or(-1)?;
    let new_seal = args.dynamic_bytes(1).ok_or(-1)?;
    if sig_slice.len() != 65 {
        return Err(-21);
    }
    if new_seal.is_empty() || new_seal.len() > MAX_SEAL_LEN {
        return Err(-14);
    }

    let mut boot_ver = [0u8; 20];
    if storage::get_into(KEY_BOOT_VERIFIER, &mut boot_ver).unwrap_or(0) != 20
        || boot_ver == [0u8; 20]
    {
        return Err(-22);
    }

    let self_addr = context::self_address();
    let seal_hash = keccak256_host(new_seal);
    let mut pre = [0u8; 23 + 20 + 20 + 32];
    pre[0..23].copy_from_slice(b"SLX_DILIGENCE_CLAIM_V1:");
    pre[23..43].copy_from_slice(&self_addr);
    pre[43..63].copy_from_slice(&caller);
    pre[63..95].copy_from_slice(&seal_hash);
    let digest = keccak256_host(&pre);

    let mut sig65 = [0u8; 65];
    sig65.copy_from_slice(sig_slice);
    if !verify_secp256k1_eoa(&boot_ver, &digest, &sig65) {
        return Err(-23);
    }

    if sov_chr != [0u8; 20] {
        let sk = admin_seal_key(&caller);
        storage::set(sk.as_slice(), new_seal);
    } else {
        upsert_admin_entry(&caller, new_seal)?;
    }
    storage::set_u64(KEY_BOOT_CLAIMED, 1);
    storage::set(KEY_BOOT_CT, &[]);
    storage::set(KEY_BOOT_VERIFIER, &[]);

    events::emit(&[EV_ADMIN_ADDED, addr_topic(&caller), addr_topic(&caller)], &[]);
    ret::write_u64_word(1);
    Ok(())
}

/// Store or refresh the PQ-wrapped `{ slidesCek32, inboxSeed32 }` key seal for an active
/// `sovereignCharter` Director, appointed Executive Officer (`CEO`, `COO`, `CTO`, `DATA_ROOM_ADMIN`),
/// or `corporateIdentity()`. Does not add them to the standalone `KEY_ADMIN_LIST`, so removing
/// their role/directorship on `CorporateCharter` automatically revokes their Admin authority!
fn handle_seal_keys_for_charter_admin(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let officer_id = args.address(0).ok_or(-1)?;
    let new_seal = args.dynamic_bytes(1).ok_or(-1)?;
    require_deployed_identity(&officer_id)?;
    if !is_charter_associated_admin(&officer_id) {
        return Err(-26);
    }
    if new_seal.is_empty() || new_seal.len() > MAX_SEAL_LEN {
        return Err(-14);
    }
    let sk = admin_seal_key(&officer_id);
    storage::set(sk.as_slice(), new_seal);
    events::emit(
        &[EV_ADMIN_ADDED, addr_topic(&officer_id), addr_topic(&caller)],
        &[],
    );
    ret::write_u64_word(1);
    Ok(())
}

fn handle_sovereign_charter(_args: &CalldataReader) -> Result<(), i32> {
    let sov = storage::get_address(KEY_SOVEREIGN_CHARTER).unwrap_or([0u8; 20]);
    ret::write_address(&sov);
    Ok(())
}

fn handle_add_admin(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let new_admin = args.address(0).ok_or(-1)?;
    let new_seal = args.dynamic_bytes(1).ok_or(-1)?;
    require_deployed_identity(&new_admin)?;
    upsert_admin_entry(&new_admin, new_seal)?;
    events::emit(
        &[EV_ADMIN_ADDED, addr_topic(&new_admin), addr_topic(&caller)],
        &[],
    );
    ret::write_u64_word(1);
    Ok(())
}

fn handle_remove_admin(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let target = args.address(0).ok_or(-1)?;
    let mut admins = [[0u8; 20]; MAX_ADMINS];
    let cnt = load_admins(&mut admins);
    if cnt <= 1 {
        return Err(-24);
    }
    let mut next = [[0u8; 20]; MAX_ADMINS];
    let mut n_cnt = 0usize;
    let mut removed = false;
    let mut i = 0;
    while i < cnt {
        if admins[i] == target {
            removed = true;
        } else {
            next[n_cnt] = admins[i];
            n_cnt += 1;
        }
        i += 1;
    }
    if !removed || n_cnt == 0 {
        return Err(-25);
    }
    save_admins(&next, n_cnt);
    let sk = admin_seal_key(&target);
    storage::set(sk.as_slice(), &[]);
    events::emit(
        &[EV_ADMIN_REMOVED, addr_topic(&target), addr_topic(&caller)],
        &[],
    );
    ret::write_u64_word(1);
    Ok(())
}

fn handle_request_access(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    let caller = context::msg_sender();
    require_deployed_identity(&caller)?;
    let enc_meta = args.dynamic_bytes(0).ok_or(-1)?;
    if enc_meta.is_empty() || enc_meta.len() > MAX_REQ_CT_LEN {
        return Err(-30);
    }

    let req_idx = ensure_indexed_requester(&caller);
    let mk = user_req_meta_key(&caller);
    storage::set(mk.as_slice(), enc_meta);

    let blk = context::block_number();
    let cur_epoch = storage::get_u64(KEY_CEK_EPOCH);
    let mut st = load_user_state(&caller);
    st.req_block = blk;
    if !(st.status == STATUS_GRANTED && st.grant_epoch == cur_epoch) {
        st.status = STATUS_PENDING;
    }
    save_user_state(&caller, &st);

    let mut ev_data = [0u8; 16];
    ev_data[0..8].copy_from_slice(&req_idx.to_be_bytes());
    ev_data[8..16].copy_from_slice(&blk.to_be_bytes());
    events::emit(&[EV_ACCESS_REQUESTED, addr_topic(&caller)], &ev_data);
    ret::write_u64_word(req_idx);
    Ok(())
}

fn handle_grant_access(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let viewer = args.address(0).ok_or(-1)?;
    let sealed_cek = args.dynamic_bytes(1).ok_or(-1)?;
    let expires_at_unix = args.u64(2).ok_or(-1)?;

    require_deployed_identity(&viewer)?;
    if sealed_cek.is_empty() || sealed_cek.len() > MAX_SEAL_LEN {
        return Err(-31);
    }

    let _ = ensure_indexed_requester(&viewer);
    let cur_epoch = storage::get_u64(KEY_CEK_EPOCH);
    let blk = context::block_number();
    let mut st = load_user_state(&viewer);
    st.status = STATUS_GRANTED;
    st.grant_epoch = cur_epoch;
    st.expires_at_unix = expires_at_unix;
    st.grant_block = blk;
    save_user_state(&viewer, &st);

    let gk = user_grant_seal_key(&viewer);
    storage::set(gk.as_slice(), sealed_cek);

    let mut ev_data = [0u8; 16];
    ev_data[0..8].copy_from_slice(&cur_epoch.to_be_bytes());
    ev_data[8..16].copy_from_slice(&expires_at_unix.to_be_bytes());
    events::emit(
        &[EV_ACCESS_GRANTED, addr_topic(&viewer), addr_topic(&caller)],
        &ev_data,
    );
    ret::write_u64_word(1);
    Ok(())
}

fn clear_viewer_grant(viewer: &[u8; 20], new_status: u8, caller: &[u8; 20]) -> Result<(), i32> {
    require_deployed_identity(viewer)?;
    let mut st = load_user_state(viewer);
    st.status = new_status;
    st.expires_at_unix = 0;
    st.grant_block = context::block_number();
    save_user_state(viewer, &st);

    let gk = user_grant_seal_key(viewer);
    storage::set(gk.as_slice(), &[]);

    events::emit(
        &[EV_ACCESS_REVOKED, addr_topic(viewer), addr_topic(caller)],
        &(new_status as u64).to_be_bytes(),
    );
    ret::write_u64_word(1);
    Ok(())
}

fn handle_revoke_access(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let viewer = args.address(0).ok_or(-1)?;
    clear_viewer_grant(&viewer, STATUS_REVOKED, &caller)
}

fn handle_reject_request(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let viewer = args.address(0).ok_or(-1)?;
    clear_viewer_grant(&viewer, STATUS_REJECTED, &caller)
}

fn handle_rotate_vault_config(args: &CalldataReader) -> Result<(), i32> {
    let _caller = require_admin_caller()?;
    let new_epoch = args.u64(0).ok_or(-1)?;
    let new_inbox_pub = args.dynamic_bytes(1).ok_or(-1)?;
    let primary_admin = args.address(2).ok_or(-1)?;
    let primary_seal = args.dynamic_bytes(3).ok_or(-1)?;

    let cur_epoch = storage::get_u64(KEY_CEK_EPOCH);
    if new_epoch <= cur_epoch {
        return Err(-40);
    }
    if new_inbox_pub.len() < 64 || new_inbox_pub.len() > MAX_INBOX_PUB_LEN {
        return Err(-16);
    }
    require_deployed_identity(&primary_admin)?;
    storage::set_u64(KEY_CEK_EPOCH, new_epoch);
    storage::set(KEY_INBOX_PUB, new_inbox_pub);
    upsert_admin_entry(&primary_admin, primary_seal)?;
    ret::write_u64_word(new_epoch);
    Ok(())
}

fn handle_get_vault_meta(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    let viewer = args.address(0).unwrap_or([0u8; 20]);
    let cek_epoch = storage::get_u64(KEY_CEK_EPOCH);
    let req_total = storage::get_u64(KEY_REQ_TOTAL);

    let mut admins = [[0u8; 20]; MAX_ADMINS];
    let admin_cnt = load_admins(&mut admins);
    let viewer_is_admin = is_admin(&viewer);
    let boot_claimed = storage::get_u64(KEY_BOOT_CLAIMED) != 0;

    let st = if viewer != [0u8; 20] {
        load_user_state(&viewer)
    } else {
        UserState::default()
    };

    let mut inbox_buf = [0u8; MAX_INBOX_PUB_LEN];
    let inbox_len = storage::get_into(KEY_INBOX_PUB, &mut inbox_buf)
        .unwrap_or(0)
        .min(MAX_INBOX_PUB_LEN);

    let mut admin_seal_buf = [0u8; MAX_SEAL_LEN];
    let admin_seal_len = if viewer_is_admin {
        let sk = admin_seal_key(&viewer);
        storage::get_into(sk.as_slice(), &mut admin_seal_buf)
            .unwrap_or(0)
            .min(MAX_SEAL_LEN)
    } else {
        0
    };

    let mut grant_seal_buf = [0u8; MAX_SEAL_LEN];
    let grant_seal_len = if st.status == STATUS_GRANTED && st.grant_epoch == cek_epoch {
        let gk = user_grant_seal_key(&viewer);
        storage::get_into(gk.as_slice(), &mut grant_seal_buf)
            .unwrap_or(0)
            .min(MAX_SEAL_LEN)
    } else {
        0
    };

    let mut boot_ct_buf = [0u8; MAX_BOOT_CT_LEN];
    let boot_ct_len = if !boot_claimed {
        storage::get_into(KEY_BOOT_CT, &mut boot_ct_buf)
            .unwrap_or(0)
            .min(MAX_BOOT_CT_LEN)
    } else {
        0
    };

    let mut out = [0u8; META_OUT_CAP];
    out[0..8].copy_from_slice(&cek_epoch.to_be_bytes());
    out[8..16].copy_from_slice(&req_total.to_be_bytes());
    out[16] = admin_cnt as u8;
    out[17] = u8::from(viewer_is_admin);
    out[18] = u8::from(boot_claimed);
    out[19] = st.status;
    out[20..28].copy_from_slice(&st.grant_epoch.to_be_bytes());
    out[28..36].copy_from_slice(&st.expires_at_unix.to_be_bytes());
    out[36..44].copy_from_slice(&st.req_block.to_be_bytes());
    out[44..52].copy_from_slice(&st.grant_block.to_be_bytes());
    out[52..54].copy_from_slice(&(inbox_len as u16).to_be_bytes());
    out[54..56].copy_from_slice(&(admin_seal_len as u16).to_be_bytes());
    out[56..58].copy_from_slice(&(grant_seal_len as u16).to_be_bytes());
    out[58..60].copy_from_slice(&(boot_ct_len as u16).to_be_bytes());

    let mut pos = 60usize;
    out[pos..pos + inbox_len].copy_from_slice(&inbox_buf[..inbox_len]);
    pos += inbox_len;
    out[pos..pos + admin_seal_len].copy_from_slice(&admin_seal_buf[..admin_seal_len]);
    pos += admin_seal_len;
    out[pos..pos + grant_seal_len].copy_from_slice(&grant_seal_buf[..grant_seal_len]);
    pos += grant_seal_len;
    out[pos..pos + boot_ct_len].copy_from_slice(&boot_ct_buf[..boot_ct_len]);
    pos += boot_ct_len;
    let sov_chr = storage::get_address(KEY_SOVEREIGN_CHARTER).unwrap_or([0u8; 20]);
    out[pos..pos + 20].copy_from_slice(&sov_chr);
    pos += 20;

    // v3 trailing metadata (backward-compatible with v1/v2 `decodeDiligenceVaultMetaHex`):
    // `[itemCount (u64 BE)][ownerIdentity (20B)][titleLen (u16 BE)][titleBytes]`
    let item_cnt = storage::get_u64(KEY_ITEM_COUNT);
    out[pos..pos + 8].copy_from_slice(&item_cnt.to_be_bytes());
    pos += 8;

    let owner_id = storage::get_address(KEY_OWNER_IDENTITY).unwrap_or_else(|| {
        if sov_chr == [0u8; 20] && admin_cnt > 0 {
            admins[0]
        } else {
            [0u8; 20]
        }
    });
    out[pos..pos + 20].copy_from_slice(&owner_id);
    pos += 20;

    let mut title_buf = [0u8; MAX_VAULT_TITLE_LEN];
    let title_len = storage::get_into(KEY_VAULT_TITLE, &mut title_buf)
        .unwrap_or(0)
        .min(MAX_VAULT_TITLE_LEN);
    out[pos..pos + 2].copy_from_slice(&(title_len as u16).to_be_bytes());
    pos += 2;
    out[pos..pos + title_len].copy_from_slice(&title_buf[..title_len]);
    pos += title_len;

    ret::write(&out[..pos]);
    Ok(())
}

// ============================================================================
// Multi-Item Personal & Corporate Encrypted File / Archive Catalog (v3)
// ============================================================================

fn u64_topic(val: u64) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[24..32].copy_from_slice(&val.to_be_bytes());
    t
}

fn item_hdr_key(item_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"dv:ihdr:").push_u64_be(item_id)
}

fn item_title_key(item_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"dv:itit:").push_u64_be(item_id)
}

fn item_kind_key(item_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"dv:iknd:").push_u64_be(item_id)
}

fn item_uri_key(item_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"dv:iuri:").push_u64_be(item_id)
}

fn item_awrap_key(item_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"dv:iawr:").push_u64_be(item_id)
}

fn item_req_total_key(item_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"dv:irtot:").push_u64_be(item_id)
}

fn item_req_idx_plus1_key(item_id: u64, addr: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"dv:iridx:")
        .push_u64_be(item_id)
        .push(addr)
}

fn item_req_addr_by_idx_key(item_id: u64, idx: u64) -> KeyBuilder<32> {
    KeyBuilder::<32>::new()
        .push(b"dv:iradr:")
        .push_u64_be(item_id)
        .push_u64_be(idx)
}

fn item_user_state_key(item_id: u64, addr: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"dv:iust:")
        .push_u64_be(item_id)
        .push(addr)
}

fn item_user_req_meta_key(item_id: u64, addr: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"dv:irmt:")
        .push_u64_be(item_id)
        .push(addr)
}

fn item_user_grant_seal_key(item_id: u64, addr: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"dv:igsl:")
        .push_u64_be(item_id)
        .push(addr)
}

#[derive(Clone, Copy)]
struct ItemHeader {
    item_epoch: u64,
    active: u8,
    total_plain_bytes: u64,
    chunk_size: u32,
    chunk_count: u64,
    created_block: u64,
    updated_block: u64,
    merkle_root: [u8; 32],
    publisher: [u8; 20],
}

impl ItemHeader {
    const LEN: usize = 97;

    fn encode(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0..8].copy_from_slice(&self.item_epoch.to_be_bytes());
        b[8] = self.active;
        b[9..17].copy_from_slice(&self.total_plain_bytes.to_be_bytes());
        b[17..21].copy_from_slice(&self.chunk_size.to_be_bytes());
        b[21..29].copy_from_slice(&self.chunk_count.to_be_bytes());
        b[29..37].copy_from_slice(&self.created_block.to_be_bytes());
        b[37..45].copy_from_slice(&self.updated_block.to_be_bytes());
        b[45..77].copy_from_slice(&self.merkle_root);
        b[77..97].copy_from_slice(&self.publisher);
        b
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::LEN {
            return None;
        }
        let rd_u64 = |off: usize| -> u64 {
            let mut a = [0u8; 8];
            a.copy_from_slice(&raw[off..off + 8]);
            u64::from_be_bytes(a)
        };
        let mut cs = [0u8; 4];
        cs.copy_from_slice(&raw[17..21]);
        let mut mr = [0u8; 32];
        mr.copy_from_slice(&raw[45..77]);
        let mut pub_addr = [0u8; 20];
        pub_addr.copy_from_slice(&raw[77..97]);
        Some(Self {
            item_epoch: rd_u64(0),
            active: raw[8],
            total_plain_bytes: rd_u64(9),
            chunk_size: u32::from_be_bytes(cs),
            chunk_count: rd_u64(21),
            created_block: rd_u64(29),
            updated_block: rd_u64(37),
            merkle_root: mr,
            publisher: pub_addr,
        })
    }
}

fn load_item_header(item_id: u64) -> Option<ItemHeader> {
    if item_id == 0 || item_id > storage::get_u64(KEY_ITEM_COUNT) {
        return None;
    }
    let hk = item_hdr_key(item_id);
    let mut buf = [0u8; ItemHeader::LEN];
    let n = storage::get_into(hk.as_slice(), &mut buf)?;
    ItemHeader::decode(&buf[..n.min(ItemHeader::LEN)])
}

fn save_item_header(item_id: u64, hdr: &ItemHeader) {
    let hk = item_hdr_key(item_id);
    storage::set(hk.as_slice(), &hdr.encode());
}

fn load_item_user_state(item_id: u64, addr: &[u8; 20]) -> UserState {
    let k = item_user_state_key(item_id, addr);
    let mut buf = [0u8; 33];
    let n = storage::get_into(k.as_slice(), &mut buf).unwrap_or(0);
    UserState::decode(&buf[..n.min(33)])
}

fn save_item_user_state(item_id: u64, addr: &[u8; 20], st: &UserState) {
    let k = item_user_state_key(item_id, addr);
    storage::set(k.as_slice(), &st.encode());
}

fn ensure_indexed_item_requester(item_id: u64, addr: &[u8; 20]) -> u64 {
    let ik = item_req_idx_plus1_key(item_id, addr);
    let existing = storage::get_u64(ik.as_slice());
    if existing > 0 {
        return existing - 1;
    }
    let tk = item_req_total_key(item_id);
    let idx = storage::get_u64(tk.as_slice());
    storage::set_u64(tk.as_slice(), idx + 1);
    storage::set_u64(ik.as_slice(), idx + 1);
    let ak = item_req_addr_by_idx_key(item_id, idx);
    storage::set(ak.as_slice(), addr);
    idx
}

fn handle_initialize_personal(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(-13);
    }
    let owner_id = args.address(0).ok_or(-1)?;
    let title = args.dynamic_bytes(1).ok_or(-1)?;
    let admin_seal = args.dynamic_bytes(2).ok_or(-1)?;
    let inbox_pub = args.dynamic_bytes(3).ok_or(-1)?;

    require_deployed_identity(&owner_id)?;
    if title.len() > MAX_VAULT_TITLE_LEN {
        return Err(-18);
    }
    if inbox_pub.len() < 64 || inbox_pub.len() > MAX_INBOX_PUB_LEN {
        return Err(-16);
    }

    storage::set_u64(KEY_INIT, 1);
    storage::set_u64(KEY_CEK_EPOCH, 1);
    storage::set_u64(KEY_BOOT_CLAIMED, 1);
    storage::set_address(KEY_OWNER_IDENTITY, &owner_id);
    if !title.is_empty() {
        storage::set(KEY_VAULT_TITLE, title);
    }
    storage::set(KEY_INBOX_PUB, inbox_pub);
    upsert_admin_entry(&owner_id, admin_seal)?;

    events::emit(
        &[EV_INITIALIZED, addr_topic(&owner_id)],
        &1u64.to_be_bytes(),
    );
    ret::write_u64_word(1);
    Ok(())
}

fn handle_initialize_corporate(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(-13);
    }
    let sov_charter = args.address(0).ok_or(-1)?;
    let officer_admin = args.address(1).ok_or(-1)?;
    let title = args.dynamic_bytes(2).ok_or(-1)?;
    let officer_seal = args.dynamic_bytes(3).ok_or(-1)?;
    let inbox_pub = args.dynamic_bytes(4).ok_or(-1)?;

    require_deployed_identity(&sov_charter)?;
    require_deployed_identity(&officer_admin)?;
    if title.len() > MAX_VAULT_TITLE_LEN {
        return Err(-18);
    }
    if officer_seal.is_empty() || officer_seal.len() > MAX_SEAL_LEN {
        return Err(-14);
    }
    if inbox_pub.len() < 64 || inbox_pub.len() > MAX_INBOX_PUB_LEN {
        return Err(-16);
    }

    storage::set_address(KEY_SOVEREIGN_CHARTER, &sov_charter);
    if !is_charter_associated_admin(&officer_admin) {
        return Err(-26);
    }

    storage::set_u64(KEY_INIT, 1);
    storage::set_u64(KEY_CEK_EPOCH, 1);
    storage::set_u64(KEY_BOOT_CLAIMED, 1);
    if !title.is_empty() {
        storage::set(KEY_VAULT_TITLE, title);
    }
    storage::set(KEY_INBOX_PUB, inbox_pub);
    let sk = admin_seal_key(&officer_admin);
    storage::set(sk.as_slice(), officer_seal);

    events::emit(
        &[EV_INITIALIZED, addr_topic(&sov_charter)],
        &1u64.to_be_bytes(),
    );
    ret::write_u64_word(1);
    Ok(())
}

fn handle_set_vault_title(args: &CalldataReader) -> Result<(), i32> {
    let _caller = require_admin_caller()?;
    let title = args.dynamic_bytes(0).ok_or(-1)?;
    if title.len() > MAX_VAULT_TITLE_LEN {
        return Err(-18);
    }
    storage::set(KEY_VAULT_TITLE, title);
    ret::write_u64_word(1);
    Ok(())
}

fn handle_vault_title(_args: &CalldataReader) -> Result<(), i32> {
    let mut buf = [0u8; MAX_VAULT_TITLE_LEN];
    let n = storage::get_into(KEY_VAULT_TITLE, &mut buf)
        .unwrap_or(0)
        .min(MAX_VAULT_TITLE_LEN);
    ret::write_abi_bytes(&buf[..n]);
    Ok(())
}

fn handle_publish_item(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let title = args.dynamic_bytes(0).ok_or(-1)?;
    let kind = args.dynamic_bytes(1).ok_or(-1)?;
    let total_plain_bytes = args.u64(2).ok_or(-1)?;
    let chunk_size_u64 = args.u64(3).ok_or(-1)?;
    let chunk_count = args.u64(4).ok_or(-1)?;
    let merkle_root = args.bytes32(5).ok_or(-1)?;
    let external_uri = args.dynamic_bytes(6).ok_or(-1)?;
    let admin_wrap = args.dynamic_bytes(7).ok_or(-1)?;

    if title.is_empty() || title.len() > MAX_ITEM_TITLE_LEN {
        return Err(-50);
    }
    if kind.is_empty() || kind.len() > MAX_ITEM_KIND_LEN {
        return Err(-51);
    }
    if chunk_size_u64 == 0 || chunk_size_u64 > (u32::MAX as u64) || chunk_count == 0 {
        return Err(-52);
    }
    if merkle_root == [0u8; 32] {
        return Err(-53);
    }
    if external_uri.len() > MAX_ITEM_URI_LEN {
        return Err(-54);
    }
    if admin_wrap.len() < 28 || admin_wrap.len() > MAX_ADMIN_WRAP_LEN {
        return Err(-55);
    }

    let item_id = storage::get_u64(KEY_ITEM_COUNT).checked_add(1).ok_or(-56)?;
    storage::set_u64(KEY_ITEM_COUNT, item_id);

    let blk = context::block_number();
    let hdr = ItemHeader {
        item_epoch: 1,
        active: 1,
        total_plain_bytes,
        chunk_size: chunk_size_u64 as u32,
        chunk_count,
        created_block: blk,
        updated_block: blk,
        merkle_root,
        publisher: caller,
    };
    save_item_header(item_id, &hdr);
    storage::set(item_title_key(item_id).as_slice(), title);
    storage::set(item_kind_key(item_id).as_slice(), kind);
    if !external_uri.is_empty() {
        storage::set(item_uri_key(item_id).as_slice(), external_uri);
    }
    storage::set(item_awrap_key(item_id).as_slice(), admin_wrap);

    let mut ev_data = [0u8; 16];
    ev_data[0..8].copy_from_slice(&total_plain_bytes.to_be_bytes());
    ev_data[8..16].copy_from_slice(&chunk_count.to_be_bytes());
    events::emit(
        &[
            EV_ITEM_PUBLISHED,
            u64_topic(item_id),
            addr_topic(&caller),
            merkle_root,
        ],
        &ev_data,
    );
    ret::write_u64_word(item_id);
    Ok(())
}

fn handle_update_item(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let item_id = args.u64(0).ok_or(-1)?;
    let title = args.dynamic_bytes(1).ok_or(-1)?;
    let kind = args.dynamic_bytes(2).ok_or(-1)?;
    let total_plain_bytes = args.u64(3).ok_or(-1)?;
    let chunk_size_u64 = args.u64(4).ok_or(-1)?;
    let chunk_count = args.u64(5).ok_or(-1)?;
    let merkle_root = args.bytes32(6).ok_or(-1)?;
    let external_uri = args.dynamic_bytes(7).ok_or(-1)?;
    let admin_wrap = args.dynamic_bytes(8).ok_or(-1)?;
    let active = args.bool(9).ok_or(-1)?;

    let mut hdr = load_item_header(item_id).ok_or(-57)?;
    if title.is_empty() || title.len() > MAX_ITEM_TITLE_LEN {
        return Err(-50);
    }
    if kind.is_empty() || kind.len() > MAX_ITEM_KIND_LEN {
        return Err(-51);
    }
    if chunk_size_u64 == 0 || chunk_size_u64 > (u32::MAX as u64) || chunk_count == 0 {
        return Err(-52);
    }
    if merkle_root == [0u8; 32] {
        return Err(-53);
    }
    if external_uri.len() > MAX_ITEM_URI_LEN {
        return Err(-54);
    }
    if admin_wrap.len() < 28 || admin_wrap.len() > MAX_ADMIN_WRAP_LEN {
        return Err(-55);
    }

    let awk = item_awrap_key(item_id);
    let mut old_awrap = [0u8; MAX_ADMIN_WRAP_LEN];
    let old_awrap_len = storage::get_into(awk.as_slice(), &mut old_awrap)
        .unwrap_or(0)
        .min(MAX_ADMIN_WRAP_LEN);
    let key_or_ciphertext_rotated =
        merkle_root != hdr.merkle_root || &old_awrap[..old_awrap_len] != admin_wrap;

    if key_or_ciphertext_rotated {
        hdr.item_epoch = hdr.item_epoch.saturating_add(1);
    }
    hdr.active = u8::from(active);
    hdr.total_plain_bytes = total_plain_bytes;
    hdr.chunk_size = chunk_size_u64 as u32;
    hdr.chunk_count = chunk_count;
    hdr.merkle_root = merkle_root;
    hdr.updated_block = context::block_number();
    save_item_header(item_id, &hdr);

    storage::set(item_title_key(item_id).as_slice(), title);
    storage::set(item_kind_key(item_id).as_slice(), kind);
    storage::set(item_uri_key(item_id).as_slice(), external_uri);
    storage::set(awk.as_slice(), admin_wrap);

    let mut ev_data = [0u8; 16];
    ev_data[0..8].copy_from_slice(&hdr.item_epoch.to_be_bytes());
    ev_data[15] = u8::from(active);
    events::emit(
        &[
            EV_ITEM_UPDATED,
            u64_topic(item_id),
            addr_topic(&caller),
            merkle_root,
        ],
        &ev_data,
    );
    ret::write_u64_word(hdr.item_epoch);
    Ok(())
}

fn handle_request_item_access(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    let item_id = args.u64(0).ok_or(-1)?;
    let enc_meta = args.dynamic_bytes(1).ok_or(-1)?;
    if enc_meta.is_empty() || enc_meta.len() > MAX_REQ_CT_LEN {
        return Err(-30);
    }
    let hdr = load_item_header(item_id).ok_or(-57)?;
    if hdr.active != 1 {
        return Err(-58);
    }
    let caller = context::msg_sender();
    require_deployed_identity(&caller)?;

    let req_idx = ensure_indexed_item_requester(item_id, &caller);
    let mk = item_user_req_meta_key(item_id, &caller);
    storage::set(mk.as_slice(), enc_meta);

    let blk = context::block_number();
    let mut st = load_item_user_state(item_id, &caller);
    st.req_block = blk;
    if !(st.status == STATUS_GRANTED && st.grant_epoch == hdr.item_epoch) {
        st.status = STATUS_PENDING;
    }
    save_item_user_state(item_id, &caller, &st);

    let mut ev_data = [0u8; 16];
    ev_data[0..8].copy_from_slice(&req_idx.to_be_bytes());
    ev_data[8..16].copy_from_slice(&blk.to_be_bytes());
    events::emit(
        &[
            EV_ITEM_ACCESS_REQUESTED,
            u64_topic(item_id),
            addr_topic(&caller),
        ],
        &ev_data,
    );
    ret::write_u64_word(req_idx);
    Ok(())
}

fn handle_grant_item_access(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let item_id = args.u64(0).ok_or(-1)?;
    let viewer = args.address(1).ok_or(-1)?;
    let sealed_cek = args.dynamic_bytes(2).ok_or(-1)?;
    let expires_at_unix = args.u64(3).ok_or(-1)?;

    let hdr = load_item_header(item_id).ok_or(-57)?;
    require_deployed_identity(&viewer)?;
    if sealed_cek.is_empty() || sealed_cek.len() > MAX_SEAL_LEN {
        return Err(-31);
    }

    let _ = ensure_indexed_item_requester(item_id, &viewer);
    let blk = context::block_number();
    let mut st = load_item_user_state(item_id, &viewer);
    st.status = STATUS_GRANTED;
    st.grant_epoch = hdr.item_epoch;
    st.expires_at_unix = expires_at_unix;
    st.grant_block = blk;
    save_item_user_state(item_id, &viewer, &st);

    let gk = item_user_grant_seal_key(item_id, &viewer);
    storage::set(gk.as_slice(), sealed_cek);

    let mut ev_data = [0u8; 16];
    ev_data[0..8].copy_from_slice(&hdr.item_epoch.to_be_bytes());
    ev_data[8..16].copy_from_slice(&expires_at_unix.to_be_bytes());
    events::emit(
        &[
            EV_ITEM_ACCESS_GRANTED,
            u64_topic(item_id),
            addr_topic(&viewer),
            addr_topic(&caller),
        ],
        &ev_data,
    );
    ret::write_u64_word(1);
    Ok(())
}

fn clear_item_viewer_grant(
    item_id: u64,
    viewer: &[u8; 20],
    new_status: u8,
    caller: &[u8; 20],
) -> Result<(), i32> {
    let _hdr = load_item_header(item_id).ok_or(-57)?;
    require_deployed_identity(viewer)?;
    let mut st = load_item_user_state(item_id, viewer);
    st.status = new_status;
    st.expires_at_unix = 0;
    st.grant_block = context::block_number();
    save_item_user_state(item_id, viewer, &st);

    let gk = item_user_grant_seal_key(item_id, viewer);
    storage::set(gk.as_slice(), &[]);

    events::emit(
        &[
            EV_ITEM_ACCESS_REVOKED,
            u64_topic(item_id),
            addr_topic(viewer),
            addr_topic(caller),
        ],
        &(new_status as u64).to_be_bytes(),
    );
    ret::write_u64_word(1);
    Ok(())
}

fn handle_revoke_item_access(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let item_id = args.u64(0).ok_or(-1)?;
    let viewer = args.address(1).ok_or(-1)?;
    clear_item_viewer_grant(item_id, &viewer, STATUS_REVOKED, &caller)
}

fn handle_reject_item_request(args: &CalldataReader) -> Result<(), i32> {
    let caller = require_admin_caller()?;
    let item_id = args.u64(0).ok_or(-1)?;
    let viewer = args.address(1).ok_or(-1)?;
    clear_item_viewer_grant(item_id, &viewer, STATUS_REJECTED, &caller)
}

fn handle_item_count(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    ret::write_u64_word(storage::get_u64(KEY_ITEM_COUNT));
    Ok(())
}

fn encode_item_wire_record(
    item_id: u64,
    hdr: &ItemHeader,
    viewer: &[u8; 20],
    viewer_is_admin: bool,
    dst: &mut [u8],
) -> Option<usize> {
    let mut title_buf = [0u8; MAX_ITEM_TITLE_LEN];
    let title_len = storage::get_into(item_title_key(item_id).as_slice(), &mut title_buf)
        .unwrap_or(0)
        .min(MAX_ITEM_TITLE_LEN);

    let mut kind_buf = [0u8; MAX_ITEM_KIND_LEN];
    let kind_len = storage::get_into(item_kind_key(item_id).as_slice(), &mut kind_buf)
        .unwrap_or(0)
        .min(MAX_ITEM_KIND_LEN);

    let mut uri_buf = [0u8; MAX_ITEM_URI_LEN];
    let uri_len = storage::get_into(item_uri_key(item_id).as_slice(), &mut uri_buf)
        .unwrap_or(0)
        .min(MAX_ITEM_URI_LEN);

    let mut awrap_buf = [0u8; MAX_ADMIN_WRAP_LEN];
    let awrap_len = if viewer_is_admin {
        storage::get_into(item_awrap_key(item_id).as_slice(), &mut awrap_buf)
            .unwrap_or(0)
            .min(MAX_ADMIN_WRAP_LEN)
    } else {
        0
    };

    let st = if *viewer != [0u8; 20] {
        load_item_user_state(item_id, viewer)
    } else {
        UserState::default()
    };

    let mut gseal_buf = [0u8; MAX_SEAL_LEN];
    let gseal_len = if st.status == STATUS_GRANTED && st.grant_epoch == hdr.item_epoch {
        storage::get_into(item_user_grant_seal_key(item_id, viewer).as_slice(), &mut gseal_buf)
            .unwrap_or(0)
            .min(MAX_SEAL_LEN)
    } else {
        0
    };

    let total_len =
        ITEM_WIRE_FIXED_LEN + title_len + kind_len + uri_len + awrap_len + gseal_len;
    if total_len > dst.len() {
        return None;
    }

    let req_total = storage::get_u64(item_req_total_key(item_id).as_slice());

    dst[0..8].copy_from_slice(&item_id.to_be_bytes());
    dst[8..16].copy_from_slice(&hdr.item_epoch.to_be_bytes());
    dst[16] = hdr.active;
    dst[17..25].copy_from_slice(&hdr.total_plain_bytes.to_be_bytes());
    dst[25..29].copy_from_slice(&hdr.chunk_size.to_be_bytes());
    dst[29..37].copy_from_slice(&hdr.chunk_count.to_be_bytes());
    dst[37..45].copy_from_slice(&hdr.created_block.to_be_bytes());
    dst[45..53].copy_from_slice(&hdr.updated_block.to_be_bytes());
    dst[53..61].copy_from_slice(&req_total.to_be_bytes());
    dst[61..93].copy_from_slice(&hdr.merkle_root);
    dst[93..113].copy_from_slice(&hdr.publisher);
    dst[113] = st.status;
    dst[114..122].copy_from_slice(&st.grant_epoch.to_be_bytes());
    dst[122..130].copy_from_slice(&st.expires_at_unix.to_be_bytes());
    dst[130..138].copy_from_slice(&st.req_block.to_be_bytes());
    dst[138..146].copy_from_slice(&st.grant_block.to_be_bytes());
    dst[146..148].copy_from_slice(&(title_len as u16).to_be_bytes());
    dst[148..150].copy_from_slice(&(kind_len as u16).to_be_bytes());
    dst[150..152].copy_from_slice(&(uri_len as u16).to_be_bytes());
    dst[152..154].copy_from_slice(&(awrap_len as u16).to_be_bytes());
    dst[154..156].copy_from_slice(&(gseal_len as u16).to_be_bytes());

    let mut p = ITEM_WIRE_FIXED_LEN;
    dst[p..p + title_len].copy_from_slice(&title_buf[..title_len]);
    p += title_len;
    dst[p..p + kind_len].copy_from_slice(&kind_buf[..kind_len]);
    p += kind_len;
    dst[p..p + uri_len].copy_from_slice(&uri_buf[..uri_len]);
    p += uri_len;
    dst[p..p + awrap_len].copy_from_slice(&awrap_buf[..awrap_len]);
    p += awrap_len;
    dst[p..p + gseal_len].copy_from_slice(&gseal_buf[..gseal_len]);
    p += gseal_len;

    Some(p)
}

fn handle_get_item(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    let item_id = args.u64(0).ok_or(-1)?;
    let viewer = args.address(1).unwrap_or([0u8; 20]);
    let Some(hdr) = load_item_header(item_id) else {
        ret::write(&[]);
        return Ok(());
    };
    let viewer_is_admin = is_admin(&viewer);
    let mut out = [0u8; ITEM_WIRE_MAX_LEN];
    if let Some(n) = encode_item_wire_record(item_id, &hdr, &viewer, viewer_is_admin, &mut out) {
        ret::write(&out[..n]);
    } else {
        ret::write(&[]);
    }
    Ok(())
}

fn handle_list_items(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    let offset = args.u64(0).unwrap_or(0);
    let limit = args.u64(1).unwrap_or(MAX_ITEMS_LIMIT).min(MAX_ITEMS_LIMIT);
    let viewer = args.address(2).unwrap_or([0u8; 20]);
    let total = storage::get_u64(KEY_ITEM_COUNT);
    let viewer_is_admin = is_admin(&viewer);

    let mut out = [0u8; ITEMS_OUT_CAP];
    out[0..8].copy_from_slice(&total.to_be_bytes());
    let mut pos = 10usize;
    let mut returned = 0u16;

    let mut i = 0u64;
    while i < limit && offset.saturating_add(i) < total {
        let item_id = offset + i + 1;
        if let Some(hdr) = load_item_header(item_id) {
            if let Some(written) =
                encode_item_wire_record(item_id, &hdr, &viewer, viewer_is_admin, &mut out[pos..])
            {
                pos += written;
                returned += 1;
            } else {
                break;
            }
        }
        i += 1;
    }

    out[8..10].copy_from_slice(&returned.to_be_bytes());
    ret::write(&out[..pos]);
    Ok(())
}

fn handle_list_item_requests(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    let item_id = args.u64(0).ok_or(-1)?;
    let offset = args.u64(1).unwrap_or(0);
    let limit = args.u64(2).unwrap_or(MAX_LIST_LIMIT).min(MAX_LIST_LIMIT);
    let _hdr = load_item_header(item_id).ok_or(-57)?;
    let total = storage::get_u64(item_req_total_key(item_id).as_slice());

    let mut out = [0u8; LIST_OUT_CAP];
    out[0..8].copy_from_slice(&total.to_be_bytes());
    let mut pos = 10usize;
    let mut returned = 0u16;

    let mut i = 0u64;
    while i < limit && offset.saturating_add(i) < total {
        let idx = offset + i;
        let ak = item_req_addr_by_idx_key(item_id, idx);
        let mut addr = [0u8; 20];
        if storage::get_into(ak.as_slice(), &mut addr).unwrap_or(0) == 20 {
            let st = load_item_user_state(item_id, &addr);
            let mk = item_user_req_meta_key(item_id, &addr);
            let mut meta_buf = [0u8; MAX_REQ_CT_LEN];
            let mlen = storage::get_into(mk.as_slice(), &mut meta_buf)
                .unwrap_or(0)
                .min(MAX_REQ_CT_LEN);

            if pos + 55 + mlen <= LIST_OUT_CAP {
                out[pos..pos + 20].copy_from_slice(&addr);
                out[pos + 20] = st.status;
                out[pos + 21..pos + 29].copy_from_slice(&st.grant_epoch.to_be_bytes());
                out[pos + 29..pos + 37].copy_from_slice(&st.expires_at_unix.to_be_bytes());
                out[pos + 37..pos + 45].copy_from_slice(&st.req_block.to_be_bytes());
                out[pos + 45..pos + 53].copy_from_slice(&st.grant_block.to_be_bytes());
                out[pos + 53..pos + 55].copy_from_slice(&(mlen as u16).to_be_bytes());
                out[pos + 55..pos + 55 + mlen].copy_from_slice(&meta_buf[..mlen]);
                pos += 55 + mlen;
                returned += 1;
            }
        }
        i += 1;
    }

    out[8..10].copy_from_slice(&returned.to_be_bytes());
    ret::write(&out[..pos]);
    Ok(())
}

/// Fast `O(1)` authorization query for off-chain gateways and future Dual-Radio (`Radio 2`) seeders.
fn handle_can_read_item(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    let item_id = args.u64(0).ok_or(-1)?;
    let viewer = args.address(1).ok_or(-1)?;
    let now_unix = args.u64(2).unwrap_or(0);

    if viewer == [0u8; 20] {
        ret::write_bool(false);
        return Ok(());
    }
    if item_id == 0 {
        if is_admin(&viewer) {
            ret::write_bool(true);
            return Ok(());
        }
        let st = load_user_state(&viewer);
        let cur_epoch = storage::get_u64(KEY_CEK_EPOCH);
        let ok = st.status == STATUS_GRANTED
            && st.grant_epoch == cur_epoch
            && (st.expires_at_unix == 0 || now_unix <= st.expires_at_unix);
        ret::write_bool(ok);
        return Ok(());
    }

    let Some(hdr) = load_item_header(item_id) else {
        ret::write_bool(false);
        return Ok(());
    };
    if is_admin(&viewer) {
        ret::write_bool(true);
        return Ok(());
    }
    if hdr.active != 1 {
        ret::write_bool(false);
        return Ok(());
    }
    let st = load_item_user_state(item_id, &viewer);
    let ok = st.status == STATUS_GRANTED
        && st.grant_epoch == hdr.item_epoch
        && (st.expires_at_unix == 0 || now_unix <= st.expires_at_unix);
    ret::write_bool(ok);
    Ok(())
}

fn handle_list_requests(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    let offset = args.u64(0).unwrap_or(0);
    let limit = args.u64(1).unwrap_or(MAX_LIST_LIMIT).min(MAX_LIST_LIMIT);
    let total = storage::get_u64(KEY_REQ_TOTAL);

    let mut out = [0u8; LIST_OUT_CAP];
    out[0..8].copy_from_slice(&total.to_be_bytes());
    let mut pos = 10usize;
    let mut returned = 0u16;

    let mut i = 0u64;
    while i < limit && offset.saturating_add(i) < total {
        let idx = offset + i;
        let ak = req_addr_by_idx_key(idx);
        let mut addr = [0u8; 20];
        if storage::get_into(ak.as_slice(), &mut addr).unwrap_or(0) == 20 {
            let st = load_user_state(&addr);
            let mk = user_req_meta_key(&addr);
            let mut meta_buf = [0u8; MAX_REQ_CT_LEN];
            let mlen = storage::get_into(mk.as_slice(), &mut meta_buf)
                .unwrap_or(0)
                .min(MAX_REQ_CT_LEN);

            if pos + 55 + mlen <= LIST_OUT_CAP {
                out[pos..pos + 20].copy_from_slice(&addr);
                out[pos + 20] = st.status;
                out[pos + 21..pos + 29].copy_from_slice(&st.grant_epoch.to_be_bytes());
                out[pos + 29..pos + 37].copy_from_slice(&st.expires_at_unix.to_be_bytes());
                out[pos + 37..pos + 45].copy_from_slice(&st.req_block.to_be_bytes());
                out[pos + 45..pos + 53].copy_from_slice(&st.grant_block.to_be_bytes());
                out[pos + 53..pos + 55].copy_from_slice(&(mlen as u16).to_be_bytes());
                out[pos + 55..pos + 55 + mlen].copy_from_slice(&meta_buf[..mlen]);
                pos += 55 + mlen;
                returned += 1;
            }
        }
        i += 1;
    }

    out[8..10].copy_from_slice(&returned.to_be_bytes());
    ret::write(&out[..pos]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::call::CallEncoder;
    use hps_sdk::{mock, selector};

    fn encode_init(
        admin: [u8; 20],
        admin_seal: &[u8],
        inbox_pub: &[u8],
        boot_ver: [u8; 20],
        boot_ct: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&selector("initialize(address,bytes,bytes,address,bytes)"));
        let head_len = 5 * 32;
        let mut head = Vec::new();
        let mut tail = Vec::new();

        let mut w_adm = [0u8; 32];
        w_adm[12..32].copy_from_slice(&admin);
        head.extend_from_slice(&w_adm);

        let push_bytes = |b: &[u8], head: &mut Vec<u8>, tail: &mut Vec<u8>| {
            let mut off_w = [0u8; 32];
            off_w[24..32].copy_from_slice(&((head_len + tail.len()) as u64).to_be_bytes());
            head.extend_from_slice(&off_w);
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
            tail.extend_from_slice(&lw);
            tail.extend_from_slice(b);
            let pad = (32 - (b.len() % 32)) % 32;
            tail.resize(tail.len() + pad, 0);
        };

        push_bytes(admin_seal, &mut head, &mut tail);
        push_bytes(inbox_pub, &mut head, &mut tail);

        let mut w_bv = [0u8; 32];
        w_bv[12..32].copy_from_slice(&boot_ver);
        head.extend_from_slice(&w_bv);

        push_bytes(boot_ct, &mut head, &mut tail);

        out.extend_from_slice(&head);
        out.extend_from_slice(&tail);
        out
    }

    #[test]
    fn request_grant_revoke_and_bootstrap_claim_lifecycle() {
        use hps_sdk::pq::slx_crypto::sovereign::{
            secp_eoa20_from_priv32, secp_sign_recoverable65,
        };

        mock::reset();
        let vault_addr = [0x77u8; 20];
        let admin0 = [0xA0u8; 20];
        let admin1 = [0xA1u8; 20];
        let viewer = [0xB1u8; 20];

        mock::register_hps(vault_addr, dispatch_calldata);
        mock::register_hps_with_code_hash(admin0, [0x11; 32], dispatch_calldata);
        mock::register_hps_with_code_hash(admin1, [0x11; 32], dispatch_calldata);
        mock::register_hps_with_code_hash(viewer, [0x11; 32], dispatch_calldata);
        mock::set_block_number(42);

        let boot_priv = keccak256_host(b"TEST_BOOT_SECRET");
        let boot_eoa = secp_eoa20_from_priv32(&boot_priv).unwrap();

        let init_cd = encode_init(admin0, &[0xAA; 80], &[0xCC; 66], boot_eoa, &[0xDD; 92]);
        mock::transact_as(admin0, vault_addr, &init_cd).unwrap();

        // 1. Viewer submits E2EE access request
        let req_cd = CallEncoder::<512>::new(selector("requestAccess(bytes)"))
            .push_u64(32)
            .push_dynamic_bytes_tail(&[0xEE; 120]);
        mock::transact_as(viewer, vault_addr, req_cd.as_slice()).unwrap();

        // 2. Admin1 claims one-time bootstrap Admin slot -> wipes boot_ct!
        let new_admin_seal = [0xABu8; 96];
        let seal_hash = keccak256_host(&new_admin_seal);
        let mut pre = [0u8; 95];
        pre[0..23].copy_from_slice(b"SLX_DILIGENCE_CLAIM_V1:");
        pre[23..43].copy_from_slice(&vault_addr);
        pre[43..63].copy_from_slice(&admin1);
        pre[63..95].copy_from_slice(&seal_hash);
        let claim_digest = keccak256_host(&pre);
        let sig65 = secp_sign_recoverable65(&boot_priv, &claim_digest).unwrap();

        let mut claim_cd = Vec::new();
        claim_cd.extend_from_slice(&selector("claimBootstrapAdmin(bytes,bytes)"));
        let mut w0 = [0u8; 32];
        w0[24..32].copy_from_slice(&64u64.to_be_bytes());
        let mut w1 = [0u8; 32];
        w1[24..32].copy_from_slice(&(64u64 + 32 + 96).to_be_bytes());
        claim_cd.extend_from_slice(&w0);
        claim_cd.extend_from_slice(&w1);
        let mut ls = [0u8; 32];
        ls[24..32].copy_from_slice(&65u64.to_be_bytes());
        claim_cd.extend_from_slice(&ls);
        claim_cd.extend_from_slice(&sig65);
        claim_cd.resize(claim_cd.len() + 31, 0);
        let mut ln = [0u8; 32];
        ln[24..32].copy_from_slice(&(new_admin_seal.len() as u64).to_be_bytes());
        claim_cd.extend_from_slice(&ln);
        claim_cd.extend_from_slice(&new_admin_seal);

        mock::transact_as(admin1, vault_addr, &claim_cd).unwrap();
        // Second claim attempt must fail (`KEY_BOOT_CLAIMED == 1`)!
        assert!(mock::transact_as(viewer, vault_addr, &claim_cd).is_err());

        // 3. Newly claimed Admin1 grants E2EE access to `viewer`
        let mut grant_cd = Vec::new();
        grant_cd.extend_from_slice(&selector("grantAccess(address,bytes,uint64)"));
        let mut w_v = [0u8; 32];
        w_v[12..32].copy_from_slice(&viewer);
        let mut w_off = [0u8; 32];
        w_off[24..32].copy_from_slice(&96u64.to_be_bytes());
        let mut w_exp = [0u8; 32];
        w_exp[24..32].copy_from_slice(&1_900_000_000u64.to_be_bytes());
        grant_cd.extend_from_slice(&w_v);
        grant_cd.extend_from_slice(&w_off);
        grant_cd.extend_from_slice(&w_exp);
        let sealed_cek = [0x55u8; 128];
        let mut l_sc = [0u8; 32];
        l_sc[24..32].copy_from_slice(&(sealed_cek.len() as u64).to_be_bytes());
        grant_cd.extend_from_slice(&l_sc);
        grant_cd.extend_from_slice(&sealed_cek);

        mock::transact_as(admin1, vault_addr, &grant_cd).unwrap();

        // 4. Query `getVaultMeta(viewer)` -> status == STATUS_GRANTED + 128B sealedCek + bootClaimed == 1 (0B bootCt)
        let meta_cd = CallEncoder::<64>::new(selector("getVaultMeta(address)")).push_address(&viewer);
        let meta_ret = mock::transact_as([0u8; 20], vault_addr, meta_cd.as_slice()).unwrap();
        assert_eq!(meta_ret[18], 1); // bootClaimed
        assert_eq!(meta_ret[19], STATUS_GRANTED);
        let grant_len = u16::from_be_bytes([meta_ret[56], meta_ret[57]]) as usize;
        let boot_len = u16::from_be_bytes([meta_ret[58], meta_ret[59]]) as usize;
        assert_eq!(grant_len, 128);
        assert_eq!(boot_len, 0);

        // 5. Revoke access -> status == STATUS_REVOKED and grant_seal wiped to 0B!
        let rev_cd = CallEncoder::<64>::new(selector("revokeAccess(address)")).push_address(&viewer);
        mock::transact_as(admin1, vault_addr, rev_cd.as_slice()).unwrap();
        let meta_after = mock::transact_as([0u8; 20], vault_addr, meta_cd.as_slice()).unwrap();
        assert_eq!(meta_after[19], STATUS_REVOKED);
        assert_eq!(u16::from_be_bytes([meta_after[56], meta_after[57]]), 0);
    }

    #[test]
    fn charter_bound_admins_require_ratification_and_auto_revoke_on_role_removal() {
        use hps_sdk::governance::{ROLE_CEO, ROLE_CTO};
        use hps_sdk::pq::slx_crypto::sovereign::{secp_eoa20_from_priv32, secp_sign_recoverable65};

        mock::reset();
        let vault_addr = [0xAA; 20];
        let charter_addr = [0xC1; 20];
        let mano_id = [0xA1; 20];
        let cto_id = [0xA2; 20];
        let viewer_id = [0xB1; 20];
        let stranger_id = [0xEE; 20];

        let boot_priv = [0x77u8; 32];
        let boot_verifier = secp_eoa20_from_priv32(&boot_priv).unwrap();

        mock::register_hps(vault_addr, dispatch_calldata);
        for id in [mano_id, cto_id, viewer_id, stranger_id] {
            mock::register_hps_with_code_hash(id, [0x11; 32], |_| 0);
        }
        mock::register_hps_with_code_hash(charter_addr, [0x88; 32], |cd| {
            let sel = [cd[0], cd[1], cd[2], cd[3]];
            if sel == selector("isActive()") {
                ret::write_bool(storage::get_u64(b"act") == 1);
                return 0;
            }
            if sel == selector("ratifyMock()") {
                storage::set_u64(b"act", 1);
                return 0;
            }
            if sel == selector("setCtoMock(bool)") {
                storage::set_u64(b"cto", u64::from(cd[35] == 1));
                return 0;
            }
            if sel == selector("hasRole(bytes32,address)") {
                let mut r = [0u8; 32];
                r.copy_from_slice(&cd[4..36]);
                let mut a = [0u8; 20];
                a.copy_from_slice(&cd[48..68]);
                let ok = (r == ROLE_CEO && a == [0xA1; 20])
                    || (r == ROLE_CTO && a == [0xA2; 20] && storage::get_u64(b"cto") == 1);
                ret::write_bool(ok);
                return 0;
            }
            ret::write_bool(false);
            0
        });

        // Initialize DiligenceVault bound to `charter_addr` (no temporary custodian EOA!)
        let inbox_pub = [0x22u8; 64];
        let boot_ct = [0x33u8; 92];
        let mut init_cd = Vec::from(&selector("initializeWithCharter(address,bytes,address,bytes)")[..]);
        let mut w_chr = [0u8; 32];
        w_chr[12..32].copy_from_slice(&charter_addr);
        let mut w_off1 = [0u8; 32];
        w_off1[31] = 128;
        let mut w_bv = [0u8; 32];
        w_bv[12..32].copy_from_slice(&boot_verifier);
        let mut w_off2 = [0u8; 32];
        w_off2[31] = 224;
        init_cd.extend_from_slice(&w_chr);
        init_cd.extend_from_slice(&w_off1);
        init_cd.extend_from_slice(&w_bv);
        init_cd.extend_from_slice(&w_off2);
        let mut l1 = [0u8; 32];
        l1[31] = 64;
        init_cd.extend_from_slice(&l1);
        init_cd.extend_from_slice(&inbox_pub);
        let mut l2 = [0u8; 32];
        l2[31] = 92;
        init_cd.extend_from_slice(&l2);
        init_cd.extend_from_slice(&boot_ct);
        init_cd.resize(init_cd.len() + 4, 0);

        mock::transact_as(mano_id, vault_addr, &init_cd).unwrap();

        let build_claim = |caller: [u8; 20], seal: &[u8]| -> Vec<u8> {
            let seal_hash = keccak256_host(seal);
            let mut pre = [0u8; 23 + 20 + 20 + 32];
            pre[0..23].copy_from_slice(b"SLX_DILIGENCE_CLAIM_V1:");
            pre[23..43].copy_from_slice(&vault_addr);
            pre[43..63].copy_from_slice(&caller);
            pre[63..95].copy_from_slice(&seal_hash);
            let sig65 = secp_sign_recoverable65(&boot_priv, &keccak256_host(&pre)).unwrap();
            let mut cd = Vec::from(&selector("claimBootstrapAdmin(bytes,bytes)")[..]);
            let mut o0 = [0u8; 32];
            o0[31] = 64;
            let mut o1 = [0u8; 32];
            o1[31] = 192;
            cd.extend_from_slice(&o0);
            cd.extend_from_slice(&o1);
            let mut ls = [0u8; 32];
            ls[31] = 65;
            cd.extend_from_slice(&ls);
            cd.extend_from_slice(&sig65);
            cd.resize(cd.len() + 31, 0);
            let mut ln = [0u8; 32];
            ln[24..32].copy_from_slice(&(seal.len() as u64).to_be_bytes());
            cd.extend_from_slice(&ln);
            cd.extend_from_slice(seal);
            cd.resize(cd.len() + (32 - (seal.len() % 32)) % 32, 0);
            cd
        };

        let mano_seal = [0x99u8; 96];
        // 1. Before Charter ratification, even `mano_id` with valid bootstrap secret CANNOT claim!
        assert_eq!(
            mock::transact_as(mano_id, vault_addr, &build_claim(mano_id, &mano_seal)),
            Err(-26)
        );

        // 2. Ratify Superlexicon CorporateCharter -> stranger still rejected, `mano_id` (ROLE_CEO) succeeds!
        mock::transact_as(mano_id, charter_addr, &selector("ratifyMock()")).unwrap();
        assert_eq!(
            mock::transact_as(stranger_id, vault_addr, &build_claim(stranger_id, &mano_seal)),
            Err(-26)
        );
        mock::transact_as(mano_id, vault_addr, &build_claim(mano_id, &mano_seal)).unwrap();

        // 3. Appoint CTO on CorporateCharter -> CTO is immediately `isViewerAdmin == true`, and Mano seals keys for CTO!
        let set_cto_on = CallEncoder::<64>::new(selector("setCtoMock(bool)")).push_bool(true);
        mock::transact_as(mano_id, charter_addr, set_cto_on.as_slice()).unwrap();

        let cto_seal = [0xAAu8; 96];
        let mut seal_cto_cd = Vec::from(&selector("sealKeysForCharterAdmin(address,bytes)")[..]);
        let mut wc = [0u8; 32];
        wc[12..32].copy_from_slice(&cto_id);
        let mut wo = [0u8; 32];
        wo[31] = 64;
        seal_cto_cd.extend_from_slice(&wc);
        seal_cto_cd.extend_from_slice(&wo);
        let mut lc = [0u8; 32];
        lc[31] = 96;
        seal_cto_cd.extend_from_slice(&lc);
        seal_cto_cd.extend_from_slice(&cto_seal);
        mock::transact_as(mano_id, vault_addr, &seal_cto_cd).unwrap();

        // CTO grants access to `viewer_id`!
        let mut grant_cd = Vec::from(&selector("grantAccess(address,bytes,uint64)")[..]);
        let mut wv = [0u8; 32];
        wv[12..32].copy_from_slice(&viewer_id);
        let mut wg = [0u8; 32];
        wg[31] = 96;
        let mut we = [0u8; 32];
        we[24..32].copy_from_slice(&1_950_000_000u64.to_be_bytes());
        grant_cd.extend_from_slice(&wv);
        grant_cd.extend_from_slice(&wg);
        grant_cd.extend_from_slice(&we);
        let mut lg = [0u8; 32];
        lg[31] = 64;
        grant_cd.extend_from_slice(&lg);
        grant_cd.extend_from_slice(&[0x55u8; 64]);
        mock::transact_as(cto_id, vault_addr, &grant_cd).unwrap();

        // 4. Remove CTO from CorporateCharter -> CTO immediately loses `isViewerAdmin`, `adminSealLen == 0`, and cannot revoke!
        let set_cto_off = CallEncoder::<64>::new(selector("setCtoMock(bool)")).push_bool(false);
        mock::transact_as(mano_id, charter_addr, set_cto_off.as_slice()).unwrap();

        let meta_cto = mock::transact_as(
            cto_id,
            vault_addr,
            CallEncoder::<64>::new(selector("getVaultMeta(address)"))
                .push_address(&cto_id)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(meta_cto[17], 0); // isViewerAdmin == false
        assert_eq!(u16::from_be_bytes([meta_cto[54], meta_cto[55]]), 0); // adminSeal hidden!
        let rev_cd = CallEncoder::<64>::new(selector("revokeAccess(address)")).push_address(&viewer_id);
        assert_eq!(mock::transact_as(cto_id, vault_addr, rev_cd.as_slice()), Err(-12));
    }

    #[test]
    fn personal_and_corporate_multi_item_merkle_vault_lifecycle() {
        mock::reset();
        let vault_addr = [0x99u8; 20];
        let owner_id = [0xA1u8; 20];
        let viewer_a = [0xB1u8; 20];
        let viewer_b = [0xB2u8; 20];

        mock::register_hps(vault_addr, dispatch_calldata);
        for id in [owner_id, viewer_a, viewer_b] {
            mock::register_hps_with_code_hash(id, [0x11; 32], |_| 0);
        }
        mock::set_block_number(100);

        let push_dyn = |b: &[u8], head_len: usize, head: &mut Vec<u8>, tail: &mut Vec<u8>| {
            let mut off_w = [0u8; 32];
            off_w[24..32].copy_from_slice(&((head_len + tail.len()) as u64).to_be_bytes());
            head.extend_from_slice(&off_w);
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
            tail.extend_from_slice(&lw);
            tail.extend_from_slice(b);
            let pad = (32 - (b.len() % 32)) % 32;
            tail.resize(tail.len() + pad, 0);
        };

        // 1. Initialize Personal Vault via `initializePersonal`
        let mut init_cd = Vec::from(&selector("initializePersonal(address,string,bytes,bytes)")[..]);
        let mut head = Vec::new();
        let mut tail = Vec::new();
        let mut w_own = [0u8; 32];
        w_own[12..32].copy_from_slice(&owner_id);
        head.extend_from_slice(&w_own);
        push_dyn(b"Mano Personal Archive Vault", 128, &mut head, &mut tail);
        push_dyn(&[0xAA; 80], 128, &mut head, &mut tail);
        push_dyn(&[0xBB; 66], 128, &mut head, &mut tail);
        init_cd.extend_from_slice(&head);
        init_cd.extend_from_slice(&tail);
        mock::transact_as(owner_id, vault_addr, &init_cd).unwrap();

        // 2. Publish 2 independent encrypted items (`item #1` single PDF, `item #2` multi-file ZIP archive)
        let encode_publish = |title: &[u8],
                              kind: &[u8],
                              plain_bytes: u64,
                              chunk_sz: u64,
                              chunks: u64,
                              root: [u8; 32],
                              uri: &[u8],
                              awrap: &[u8]|
         -> Vec<u8> {
            let mut cd = Vec::from(
                &selector("publishItem(string,string,uint64,uint64,uint64,bytes32,string,bytes)")[..],
            );
            let hl = 8 * 32;
            let mut h = Vec::new();
            let mut t = Vec::new();
            push_dyn(title, hl, &mut h, &mut t);
            push_dyn(kind, hl, &mut h, &mut t);
            for v in [plain_bytes, chunk_sz, chunks] {
                let mut w = [0u8; 32];
                w[24..32].copy_from_slice(&v.to_be_bytes());
                h.extend_from_slice(&w);
            }
            h.extend_from_slice(&root);
            push_dyn(uri, hl, &mut h, &mut t);
            push_dyn(awrap, hl, &mut h, &mut t);
            cd.extend_from_slice(&h);
            cd.extend_from_slice(&t);
            cd
        };

        let root1 = [0x11u8; 32];
        let root2 = [0x22u8; 32];
        let awrap1 = [0xC1u8; 60];
        let awrap2 = [0xC2u8; 60];

        // Non-admin cannot publish
        let pub1 = encode_publish(
            b"Q4 Financials.pdf",
            b"application/pdf",
            52_400,
            16_384,
            4,
            root1,
            b"",
            &awrap1,
        );
        assert_eq!(mock::transact_as(viewer_a, vault_addr, &pub1), Err(-12));

        let r1 = mock::transact_as(owner_id, vault_addr, &pub1).unwrap();
        assert_eq!(r1[31], 1);
        let pub2 = encode_publish(
            b"Board-Bundle.zip",
            b"slx/archive-zip",
            198_000,
            16_384,
            13,
            root2,
            b"https://files.example/board.slxvault",
            &awrap2,
        );
        let r2 = mock::transact_as(owner_id, vault_addr, &pub2).unwrap();
        assert_eq!(r2[31], 2);

        // 3. `viewer_a` requests access ONLY to item #2
        let mut req2 = Vec::from(&selector("requestItemAccess(uint64,bytes)")[..]);
        let mut w_id2 = [0u8; 32];
        w_id2[31] = 2;
        let mut w_off = [0u8; 32];
        w_off[31] = 64;
        req2.extend_from_slice(&w_id2);
        req2.extend_from_slice(&w_off);
        let mut l_req = [0u8; 32];
        l_req[31] = 96;
        req2.extend_from_slice(&l_req);
        req2.extend_from_slice(&[0xEE; 96]);
        mock::transact_as(viewer_a, vault_addr, &req2).unwrap();

        // 4. Before grant, `canReadItem(2, viewer_a, 1000)` is false, while `owner_id` is true
        let can_read = |item_id: u64, who: [u8; 20], now: u64| -> bool {
            let cd = CallEncoder::<128>::new(selector("canReadItem(uint64,address,uint64)"))
                .push_u64(item_id)
                .push_address(&who)
                .push_u64(now);
            let res = mock::transact_static_as([0; 20], vault_addr, cd.as_slice()).unwrap();
            res[31] == 1
        };
        assert!(!can_read(2, viewer_a, 1000));
        assert!(can_read(2, owner_id, 1000));

        // 5. Owner grants `viewer_a` access to item #2 with expiry = 2000
        let mut gr2 = Vec::from(&selector("grantItemAccess(uint64,address,bytes,uint64)")[..]);
        gr2.extend_from_slice(&w_id2);
        let mut w_va = [0u8; 32];
        w_va[12..32].copy_from_slice(&viewer_a);
        gr2.extend_from_slice(&w_va);
        let mut w_goff = [0u8; 32];
        w_goff[31] = 128;
        gr2.extend_from_slice(&w_goff);
        let mut w_exp = [0u8; 32];
        w_exp[24..32].copy_from_slice(&2000u64.to_be_bytes());
        gr2.extend_from_slice(&w_exp);
        let mut l_gs = [0u8; 32];
        l_gs[31] = 128;
        gr2.extend_from_slice(&l_gs);
        gr2.extend_from_slice(&[0x77; 128]);
        mock::transact_as(owner_id, vault_addr, &gr2).unwrap();

        // `viewer_a` can read item #2 at t=1500, CANNOT read item #1, and CANNOT read item #2 after expiry t=2001!
        assert!(can_read(2, viewer_a, 1500));
        assert!(!can_read(1, viewer_a, 1500));
        assert!(!can_read(2, viewer_a, 2001));
        assert!(!can_read(2, viewer_b, 1500));

        // 6. Verify `getItem(2, viewer_a)` hides `adminWrap` (`len == 0`) & exposes `viewerGrantSeal` (`len == 128`),
        //    whereas `getItem(2, owner_id)` exposes `adminWrap` (`len == 60`)!
        let gi_va = mock::transact_static_as(
            [0; 20],
            vault_addr,
            CallEncoder::<96>::new(selector("getItem(uint64,address)"))
                .push_u64(2)
                .push_address(&viewer_a)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(u16::from_be_bytes([gi_va[152], gi_va[153]]), 0); // adminWrap hidden from viewer!
        assert_eq!(u16::from_be_bytes([gi_va[154], gi_va[155]]), 128); // viewerGrantSeal returned!

        let gi_own = mock::transact_static_as(
            [0; 20],
            vault_addr,
            CallEncoder::<96>::new(selector("getItem(uint64,address)"))
                .push_u64(2)
                .push_address(&owner_id)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(u16::from_be_bytes([gi_own[152], gi_own[153]]), 60); // adminWrap returned to owner!

        // 7. Revoke item #2 for `viewer_a` -> wipes seal and `canReadItem(2, viewer_a, 1500)` becomes false!
        let rev2 = CallEncoder::<96>::new(selector("revokeItemAccess(uint64,address)"))
            .push_u64(2)
            .push_address(&viewer_a);
        mock::transact_as(owner_id, vault_addr, rev2.as_slice()).unwrap();
        assert!(!can_read(2, viewer_a, 1500));
    }
}
