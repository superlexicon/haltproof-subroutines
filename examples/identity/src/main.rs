//! On-Chain Identity **Haltproof Subroutine (HPS)** built with `hps-sdk`.
//!
//! All state-changing interactions with `IdentityRegistry`, `Constitution`, `Authorization`,
//! `AssetLedger`, and `AssetPair_OTC` occur through a verified `Identity` HPS instance so
//! `context::msg_sender()` inside those target subroutines is always the calling Identity's
//! 20-byte HPS address (`context::self_address()`).
//!
//! Provides both general-purpose `execute(address targetHps, bytes callData)` forwarding and
//! ergonomic typed entrypoints for authorization workflows and asset ledger operations.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::{
    verify_and_consume_auth, ActionHasher,
    IDENTITY_STATE_ACTIVE, IDENTITY_STATE_PENDING_TAKEOVER, IDENTITY_STATE_UNINITIALIZED,
    PERSON_TYPE_CORPORATE, PERSON_TYPE_NATURAL, POLICY_BOARD_RESOLUTION,
};
use hps_sdk::keccak::keccak256;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::vrf::{
    ec_elgamal_lincomb, IDENTITY_POINT_BYTES, SCALAR_ONE_BYTES,
};
#[cfg(test)]
use hps_sdk::vrf::ED25519_BASEPOINT_BYTES;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

const IDENTITY_INITIALIZED: [u8; 32] = event_topic("IdentityInitialized(address,string)");
const NICKNAME_UPDATED: [u8; 32] = event_topic("NicknameUpdated(address,string)");
const DELEGATE_UPDATED: [u8; 32] = event_topic("DelegateUpdated(address,bool)");
const EXECUTED_CALL: [u8; 32] = event_topic("Executed(address,bytes4)");
const AUTH_SIGNED: [u8; 32] = event_topic("AuthorizationSigned(address,uint64)");
const HFS_ASSOC_UPDATED: [u8; 32] =
    event_topic("HfsAssociationUpdated(address,bytes32,uint64)");
const HFS_ASSOC_NOTIFIED: [u8; 32] =
    event_topic("HfsAssociationNotified(address,bytes32,address)");
const DELEGATED_HFS_ASSOC_UPDATED: [u8; 32] =
    event_topic("DelegatedHfsAssociationUpdated(address,address,bytes32,uint64)");
const ENCRYPTION_KEYS_UPDATED: [u8; 32] =
    event_topic("EncryptionKeysUpdated(address,bytes32)");
const PROFILE_DETAILS_UPDATED: [u8; 32] =
    event_topic("ProfileDetailsUpdated(address,bytes32)");

/// Validity states for subroutines in this Identity's Associated HFS Register:
/// - `0` (`UNLISTED`): Not recorded in this Identity's register.
/// - `1` (`PENDING`): Inbound / unverified association awaiting owner review (shown in Spam/Unverified).
/// - `2` (`WHITELISTED`): Validly associated & whitelisted by owner/delegate.
/// - `3` (`SPAM`): Explicitly rejected / blocked as spam; outbound calls to this HFS revert (`-29`).
pub const HFS_STATUS_UNLISTED: u8 = 0;
pub const HFS_STATUS_PENDING: u8 = 1;
pub const HFS_STATUS_WHITELISTED: u8 = 2;
pub const HFS_STATUS_SPAM: u8 = 3;

pub const IDENTITY_ABI_VERSION: u64 = 11;
const MAX_EXEC_BATCH_CALLS: usize = 16;
const MAX_PROFILE_FIELD_LEN: usize = 1024;
const MAX_CORP_KEY_SEAL_LEN: usize = 2048;
const MAX_HFS_LABEL_LEN: usize = 64;
const FIXED_HFS_REC_HDR: usize = 83; // [status:1][addr:20][type_id:32][blk:8][actor:20][lbl_len:2]
const MAX_HFS_REC_BYTES: usize = FIXED_HFS_REC_HDR + MAX_HFS_LABEL_LEN;
const MAX_HFS_SLICE_LIMIT: u64 = 64;
const HFS_SLICE_OUT_CAP: usize = 16 + (MAX_HFS_SLICE_LIMIT as usize) * (8 + MAX_HFS_REC_BYTES);
const MAX_TOTAL_HFS_ENTRIES: u64 = 512;
const MAX_BATCH_ENTRIES: usize = 32;

const MAX_DEV_LABEL_LEN: usize = 32;
const HYBRID_KEM_EK_LEN: usize = 1600; // ML-KEM-1024 (1568B) || X25519 (32B)
pub const ERR_PASSKEY_CUSTODY_LOCKED: i32 = -44;
pub const ERR_SELF_CALL_FORBIDDEN: i32 = -45;
pub const ERR_DUAL_AUTH_REQUIRED: i32 = -46;
pub const ERR_IDENTITY_PENDING_TAKEOVER: i32 = -48;
pub const ERR_INVALID_TAKEOVER_PROOF: i32 = -49;
pub const ERR_NOT_BODY_CORPORATE: i32 = -50;
pub const ERR_NOT_NATURAL_PERSON: i32 = -51;
pub const ERR_CHARTER_BYPASS_FORBIDDEN: i32 = -52;

pub const SECOND_FACTOR_MASTER_KEY: u8 = 1;
pub const SECOND_FACTOR_PASSKEY: u8 = 2;

pub const MASTER_EMERG_NONE: u8 = 0;
pub const MASTER_EMERG_TIMELOCKED: u8 = 1;
pub const MASTER_EMERG_FINALIZED: u8 = 2;
pub const MASTER_EMERG_CANCELLED: u8 = 3;
const MIN_MASTER_EMERG_TIMELOCK_BLOCKS: u64 = 4;
const MAX_MASTER_EMERG_TIMELOCK_BLOCKS: u64 = 100_000;

const MAX_PASSKEY_SLOTS: usize = 4;
const PRF_WRAPPED_E2EE_LEN: usize = 60; // [iv:12 || aes256gcm_cipher:32 || tag:16]
const HYBRID_SEALED_KEY32_LEN: usize = 1660; // ML-KEM-1024 || X25519 || AES-256-GCM(key32)
pub const PASSKEY_STATUS_EMPTY: u8 = 0;
pub const PASSKEY_STATUS_ACTIVE: u8 = 1;
pub const PASSKEY_STATUS_REVOKED: u8 = 2;

const KEY_INIT: &[u8] = b"id:init";
const KEY_OWNER: &[u8] = b"id:owner";
const KEY_HANDLE: &[u8] = b"id:handle";
const KEY_NICKNAME: &[u8] = b"id:nick";
const KEY_FULL_NAME: &[u8] = b"id:fullname";
const KEY_BILLING_ADDR: &[u8] = b"id:bill_addr";
const KEY_SHIPPING_ADDR: &[u8] = b"id:ship_addr";
const KEY_HFS_COUNT: &[u8] = b"id:hfs:cnt";
const KEY_SECP_PUB64: &[u8] = b"id:enc:secp64";
const KEY_ED_PUB32: &[u8] = b"id:enc:ed32";
const KEY_HYBRID_KEM_EK: &[u8] = b"id:enc:kem1600";
const KEY_PASSKEY_NONCE: &[u8] = b"id:pk:nonce";
const KEY_PASSKEY_ADMIN_ACTIVE: &[u8] = b"id:pk:adm";
const KEY_PASSKEY_REPLAY_RING: &[u8] = b"id:pk:rpl";
const KEY_MASTER_ADDR: &[u8] = b"id:mk:addr";
const KEY_MASTER_WRAPPED_E2EE: &[u8] = b"id:mk:wrap";
const KEY_MASTER_EMERG: &[u8] = b"id:mk:emg";
const KEY_DELEGATE_EPOCH: &[u8] = b"id:del:ep";
const KEY_PERSON_TYPE: &[u8] = b"id:ptype";
const KEY_LIFECYCLE_STATE: &[u8] = b"id:lstate";
const KEY_TAKEOVER_VERIFIER: &[u8] = b"id:tk:vrf";
const KEY_CORP_CHARTER: &[u8] = b"id:corp:chr";
const KEY_CORP_REGISTRY: &[u8] = b"id:corp:reg";
const TAG_CORP_EXECUTE: [u8; 32] = keccak256(b"BODY_CORPORATE_EXECUTE_V1");
const EV_PROVISIONED_PENDING_TAKEOVER: [u8; 32] =
    event_topic("IdentityProvisionedPendingTakeover(address,address)");
const EV_NATURAL_IDENTITY_CLAIMED: [u8; 32] =
    event_topic("NaturalPersonIdentityClaimed(address,address)");
const EV_BODY_CORPORATE_INITIALIZED: [u8; 32] =
    event_topic("BodyCorporateIdentityInitialized(address,address)");
const EV_CORP_OFFICER_KEY_SEALED: [u8; 32] =
    event_topic("CorporateOfficerKeySealed(address,uint64)");
const PASSKEY_ADDED: [u8; 32] = event_topic("PasskeyAdded(uint64,bytes32,address)");
const PASSKEY_REMOVED: [u8; 32] = event_topic("PasskeyRemoved(uint64,bytes32)");
const PASSKEY_PRF_SEALED: [u8; 32] = event_topic("PasskeyPrfSealed(uint64,address)");
const PASSKEY_PAIR_ANNOUNCED: [u8; 32] = event_topic("PasskeyPairingAnnounced(address,bytes32)");
const PASSKEY_METADATA_UPDATED: [u8; 32] = event_topic("PasskeyMetadataUpdated(uint64,uint64)");
const MASTER_KEY_UPDATED: [u8; 32] = event_topic("MasterKeyUpdated(address,address)");
const EV_MASTER_EMERG_INITIATED: [u8; 32] = event_topic("MasterEmergencyInitiated(uint64,uint64,address)");
const EV_MASTER_EMERG_CANCELLED: [u8; 32] = event_topic("MasterEmergencyCancelled(uint64,uint64)");
const EV_MASTER_EMERG_FINALIZED: [u8; 32] = event_topic("MasterEmergencyFinalized(uint64,address)");

static mut ID_VIEW_OUT: [u8; 8192] = [0u8; 8192];

hps_entry! {
    "initialize(address,string)"                                                      => handle_initialize,
    "initializeWithNickname(address,string,string)"                                   => handle_initialize_with_nickname,
    "initializeWithKeys(address,string,string,bytes,bytes32)"                         => handle_initialize_with_keys,
    "initializeWithProfile(address,string,string,bytes,bytes32,string,string,string)" => handle_initialize_with_profile,
    "setEncryptionKeys(bytes,bytes32)"                                                => handle_set_encryption_keys,
    "setNickname(string)"                                                             => handle_set_nickname,
    "setProfile(string,string,string,string)"                                         => handle_set_profile,
    "setProfileAndSync(string,string,string,string,address,bytes)"                    => handle_set_profile_and_sync,
    "setContactDetails(string,string,string)"                                         => handle_set_contact_details,
    "setFullName(string)"                                                             => handle_set_full_name,
    "setBillingAddress(string)"                                                       => handle_set_billing_address,
    "setShippingAddress(string)"                                                      => handle_set_shipping_address,
    "setDelegate(address,bool)"                                                       => handle_set_delegate,
    "execute(address,bytes)"                                                          => handle_execute,
    "executeBatch(bytes)"                                                             => handle_execute_batch,
    "executeBatchAndAssociate(bytes,bytes)"                                           => handle_execute_batch_and_associate,
    "initCharterAuth(address,address,address,address,bytes32,bytes32)"                => handle_init_constitution_auth,
    "initConstitutionAuth(address,address,address,address,bytes32,bytes32)"           => handle_init_constitution_auth,
    "initOracleAuth(address,address,address,address,bytes32,uint64)"                  => handle_init_oracle_auth,
    "initTransferAuction(address,address,address,address)"                            => handle_init_transfer_auction,
    "initShareIssuance(address,address,address,address,uint64,uint64)"                => handle_init_share_issuance,
    "approveAuth(address)"                                                            => handle_approve_auth,
    "approveAndFinalizeAuth(address)"                                                 => handle_approve_and_finalize_auth,
    "finalizeAuth(address)"                                                           => handle_finalize_auth,
    "placeBuyOrder(address,uint64,uint64)"                                            => handle_place_buy_order,
    "cancelBuyOrder(address,uint64)"                                                  => handle_cancel_buy_order,
    "placeSellOrder(address,uint64,uint64)"                                           => handle_place_sell_order,
    "settleTransferAuction(address,address)"                                          => handle_settle_transfer_auction,
    "placeBuyOrderViaShareCapital(address,address,uint64,uint64)"                     => handle_place_buy_order_via_sc,
    "cancelBuyOrderViaShareCapital(address,address,uint64)"                           => handle_cancel_buy_order_via_sc,
    "placeSellOrderViaShareCapital(address,address,uint64,uint64)"                    => handle_place_sell_order_via_sc,
    "settleAuctionViaShareCapital(address,address,address)"                           => handle_settle_auction_via_sc,
    "settleIssuanceViaShareCapital(address,address,address)"                          => handle_settle_issuance_via_sc,
    "refundFailedAuctionViaShareCapital(address,address)"                             => handle_refund_failed_auction_via_sc,
    "transferBankBalance(address,address,uint64)"                                     => handle_transfer_bank_balance,
    "setShareEscrowAccount(address,address,address,address)"                          => handle_set_share_escrow_account,
    "setOperatingAccount(address,address,address,address)"                            => handle_set_operating_account,
    "registerShareClass(address,address,uint64,uint64,uint64,address)"                => handle_register_share_class,
    "authorizeFuturesUnderwriting(address,address,uint64,address)"                    => handle_authorize_futures_underwriting,
    "underwriteFutures(address,uint64)"                                               => handle_underwrite_futures,
    "closeUnderwrittenFutures(address,uint64)"                                        => handle_close_underwritten_futures,
    "setAttachedDex(address,address,address)"                                         => handle_set_attached_dex,
    "dexPlaceBid(address,uint64,uint64)"                                              => handle_dex_place_bid,
    "dexPlaceAsk(address,uint64,uint64)"                                              => handle_dex_place_ask,
    "dexCancelOrder(address,uint64)"                                                  => handle_dex_cancel_order,
    "dexMatchBlock(address)"                                                          => handle_dex_match_block,
    "upsertProduct(address,bytes32,uint64,uint64,bytes,address)"                      => handle_upsert_product,
    "restockProduct(address,bytes32,uint64,uint64,address)"                           => handle_restock_product,
    "setProductPrice(address,bytes32,uint64,address)"                                 => handle_set_product_price,
    "buyProduct(address,bytes32,uint64)"                                              => handle_buy_product,
    "issueAsset(address,address,uint64,address)"                                      => handle_issue_asset,
    "cancelAsset(address,address,uint64,address)"                                     => handle_cancel_asset,
    "transferAsset(address,address,address,uint64,address)"                           => handle_transfer_asset,
    "approveAsset(address,address,uint64,address)"                                    => handle_approve_asset,
    "addDirector(address,address,address)"                                            => handle_add_director,
    "removeDirector(address,address,address)"                                         => handle_remove_director,
    "grantRole(address,bytes32,address,address)"                                      => handle_grant_role,
    "revokeRole(address,bytes32,address,address)"                                     => handle_revoke_role,
    "defineRole(address,bytes32,address)"                                             => handle_define_role,
    "setFunctionAuth(address,address,bytes4,bytes32,address)"                         => handle_set_function_auth,
    "authorizeModule(address,address,bytes32,bool,address)"                           => handle_authorize_module,
    "activateCharter(address,address)"                                                => handle_activate_charter,
    "identityVersion()"                                                               => handle_identity_version,
    "setHfsAssociation(address,bytes32,uint64,string)"                                => handle_set_hfs_association,
    "setHfsAssociationBatch(bytes)"                                                   => handle_set_hfs_association_batch,
    "notifyHfsAssociation(address,bytes32,string)"                                    => handle_notify_hfs_association,
    "getHfsAssociationStatus(address)"                                                => handle_get_hfs_association_status,
    "isHfsWhitelisted(address)"                                                       => handle_is_hfs_whitelisted,
    "getHfsAssociationCount()"                                                        => handle_get_hfs_association_count,
    "getHfsAssociationsSlice(uint64,uint64)"                                          => handle_get_hfs_associations_slice,
    "setDelegatedHfsAssociation(address,bytes32,uint64,string)"                       => handle_set_delegated_hfs_association,
    "setDelegatedHfsAssociationBatch(bytes)"                                          => handle_set_delegated_hfs_association_batch,
    "notifyDelegatedHfsAssociation(address,address,bytes32,string)"                   => handle_notify_delegated_hfs_association,
    "getDelegatedHfsAssociationStatus(address,address)"                               => handle_get_delegated_hfs_association_status,
    "getDelegatedHfsAssociationsSlice(address,uint64,uint64)"                         => handle_get_delegated_hfs_associations_slice,
    "owner()"                                                                         => handle_owner,
    "isAuthorized(address)"                                                           => handle_is_authorized,
    "isOwnerDevice(address)"                                                          => handle_is_owner_device,
    "hasApprovedAuth(address)"                                                        => handle_has_approved_auth,
    "handle()"                                                                        => handle_handle,
    "nickname()"                                                                      => handle_nickname,
    "fullName()"                                                                      => handle_full_name,
    "billingAddress()"                                                                => handle_billing_address,
    "shippingAddress()"                                                               => handle_shipping_address,
    "balanceIn(address)"                                                              => handle_balance_in,
    "encryptionKeys()"                                                                => handle_encryption_keys,
    "secp256k1PubKey()"                                                               => handle_secp256k1_pubkey,
    "ed25519PubKey()"                                                                 => handle_ed25519_pubkey,
    "setHybridKemKey(bytes)"                                                          => handle_set_hybrid_kem_key,
    "hybridKemPubKey()"                                                               => handle_hybrid_kem_pubkey,
    "announcePasskeyPairing(bytes,bytes)"                                             => handle_announce_passkey_pairing,
    "sealPasskeyPrfBackup(uint64,bytes,bytes,bytes,bytes)"                            => handle_seal_passkey_prf_backup,
    "authorizeSessionWithPasskey(uint64,address,bool,uint64,bytes,bytes,bytes)"       => handle_authorize_session_with_passkey,
    "updatePasskeyMetadata(uint64,uint64,string)"                                     => handle_update_passkey_metadata,
    "executeWithPasskey(address,bytes,bytes,bytes,bytes)"                             => handle_execute_with_passkey,
    "executeWithPasskeySlot(uint64,address,bytes,bytes,bytes,bytes)"                  => handle_execute_with_passkey_slot,
    "executeBatchWithPasskeySlot(uint64,bytes,bytes,bytes,bytes)"                     => handle_execute_batch_with_passkey_slot,
    "verifyPasskeyAssertion(uint64,bytes32,bytes,bytes,bytes)"                        => handle_verify_passkey_assertion,
    "getPasskeys()"                                                                   => handle_get_passkeys,
    "activePasskeyCount()"                                                            => handle_active_passkey_count,
    "passkeyPubKey()"                                                                 => handle_passkey_pubkey,
    "passkeyNonce()"                                                                  => handle_passkey_nonce,
    "initializeWithPasskeyAndMaster(address,string,string,bytes,bytes32,string,string,string,bytes,address,bytes)" => handle_initialize_with_passkey_and_master,
    "initializeFullAndRegister(address,string,string,bytes,bytes32,bytes,string,string,string,bytes,address,bytes,address,bytes,address,address)" => handle_initialize_full_and_register,
    "enrollFirstPasskeyWithMaster(bytes,address,bytes)"                               => handle_enroll_first_passkey_with_master,
    "addPasskeyDual(uint64,bytes,address,bytes,bytes,bytes,bytes,bytes)"              => handle_add_passkey_dual,
    "removePasskeyDual(uint64,uint64,address,bytes,bytes32,bytes,bytes,bytes,bytes,bytes)" => handle_remove_passkey_dual,
    "rotateMasterKeyDual(uint64,address,bytes,bytes,bytes,bytes,bytes)"               => handle_rotate_master_key_dual,
    "initiateMasterEmergencyRecovery(bytes,address,uint64,bytes)"                     => handle_initiate_master_emergency_recovery,
    "cancelMasterEmergencyRecovery(uint64,bytes,bytes,bytes)"                         => handle_cancel_master_emergency_recovery,
    "finalizeMasterEmergencyRecovery()"                                               => handle_finalize_master_emergency_recovery,
    "getMasterRecoveryInfo()"                                                         => handle_get_master_recovery_info,
    "initializePendingNaturalPerson(string,string,string,address)"                    => handle_initialize_pending_natural_person,
    "claimNaturalPersonOwnership(address,bytes,bytes32,bytes,bytes,address,bytes,bytes)" => handle_claim_natural_person_ownership,
    "claimNaturalPersonAndActivate(address,bytes,bytes32,bytes,bytes,address,bytes,bytes,string,string,string,address,address,address)" => handle_claim_natural_person_and_activate,
    "initializeBodyCorporate(address,address,string,string,string,bytes,bytes32,bytes)" => handle_initialize_body_corporate,
    "executeWithCharterAuth(address,bytes,address)"                                   => handle_execute_with_charter_auth,
    "executeBatchWithCharterAuth(bytes,address)"                                      => handle_execute_batch_with_charter_auth,
    "setCorporateOfficerKeySeal(address,bytes)"                                       => handle_set_corporate_officer_key_seal,
    "getCorporateOfficerKeySeal(address)"                                             => handle_get_corporate_officer_key_seal,
    "personType()"                                                                    => handle_person_type,
    "lifecycleState()"                                                                => handle_lifecycle_state,
    "isActive()"                                                                      => handle_is_active,
    "takeoverVerifier()"                                                              => handle_takeover_verifier,
    "corporateCharter()"                                                              => handle_corporate_charter,
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

fn delegate_key(actor: &[u8; 20]) -> KeyBuilder<40> {
    let ep = storage::get_u64(KEY_DELEGATE_EPOCH);
    if ep == 0 {
        KeyBuilder::<40>::new().push(b"del:").push(actor)
    } else {
        KeyBuilder::<40>::new()
            .push(b"del2:")
            .push_u64_be(ep)
            .push(actor)
    }
}

fn auth_stamp_key(auth_obj: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"ast:").push(auth_obj)
}

fn hfs_status_key(ns_id: Option<&[u8; 20]>, hfs_addr: &[u8; 20]) -> KeyBuilder<64> {
    match ns_id {
        Some(sub) => KeyBuilder::<64>::new()
            .push(b"dhfs:st:")
            .push(sub)
            .push(hfs_addr),
        None => KeyBuilder::<64>::new().push(b"id:hfs:st:").push(hfs_addr),
    }
}

fn hfs_idx_key(ns_id: Option<&[u8; 20]>, hfs_addr: &[u8; 20]) -> KeyBuilder<64> {
    match ns_id {
        Some(sub) => KeyBuilder::<64>::new()
            .push(b"dhfs:idx:")
            .push(sub)
            .push(hfs_addr),
        None => KeyBuilder::<64>::new().push(b"id:hfs:idx:").push(hfs_addr),
    }
}

fn hfs_count_key(ns_id: Option<&[u8; 20]>) -> KeyBuilder<48> {
    match ns_id {
        Some(sub) => KeyBuilder::<48>::new().push(b"dhfs:cnt:").push(sub),
        None => KeyBuilder::<48>::new().push(KEY_HFS_COUNT),
    }
}

fn hfs_item_key(ns_id: Option<&[u8; 20]>, idx: u64) -> KeyBuilder<64> {
    match ns_id {
        Some(sub) => KeyBuilder::<64>::new()
            .push(b"dhfs:itm:")
            .push(sub)
            .push_u64_be(idx),
        None => KeyBuilder::<64>::new()
            .push(b"id:hfs:itm:")
            .push_u64_be(idx),
    }
}

fn get_hfs_status_ns(ns_id: Option<&[u8; 20]>, hfs_addr: &[u8; 20]) -> u8 {
    if *hfs_addr == [0u8; 20] {
        return HFS_STATUS_UNLISTED;
    }
    let sk = hfs_status_key(ns_id, hfs_addr);
    storage::get_u64(sk.as_slice()) as u8
}

fn has_deployed_wasm(addr: &[u8; 20]) -> bool {
    if *addr == [0u8; 20] {
        return false;
    }
    match context::code_hash_of(addr) {
        Some(h) => h != [0u8; 32],
        None => false,
    }
}

fn pack_hfs_record(
    status: u8,
    hfs_addr: &[u8; 20],
    type_id: &[u8; 32],
    updated_block: u64,
    actor: &[u8; 20],
    label: &[u8],
    out: &mut [u8; MAX_HFS_REC_BYTES],
) -> usize {
    let lbl_len = label.len().min(MAX_HFS_LABEL_LEN);
    out[0] = status;
    out[1..21].copy_from_slice(hfs_addr);
    out[21..53].copy_from_slice(type_id);
    out[53..61].copy_from_slice(&updated_block.to_be_bytes());
    out[61..81].copy_from_slice(actor);
    out[81..83].copy_from_slice(&(lbl_len as u16).to_be_bytes());
    out[83..83 + lbl_len].copy_from_slice(&label[..lbl_len]);
    83 + lbl_len
}

fn upsert_hfs_record_ns(
    ns_id: Option<&[u8; 20]>,
    hfs_addr: &[u8; 20],
    type_id: &[u8; 32],
    status: u8,
    actor: &[u8; 20],
    label: &[u8],
) -> Result<(u64, [u8; 32]), i32> {
    if *hfs_addr == [0u8; 20] {
        return Err(-23);
    }
    if status != HFS_STATUS_PENDING
        && status != HFS_STATUS_WHITELISTED
        && status != HFS_STATUS_SPAM
    {
        return Err(-26);
    }
    if label.len() > MAX_HFS_LABEL_LEN {
        return Err(-27);
    }
    if (status == HFS_STATUS_WHITELISTED || status == HFS_STATUS_PENDING)
        && !has_deployed_wasm(hfs_addr)
    {
        return Err(-28); // Must be a deployed WASM HFS subroutine (not a raw EOA)
    }

    let ik_lookup = hfs_idx_key(ns_id, hfs_addr);
    let existing_plus_one = storage::get_u64(ik_lookup.as_slice());
    let now = context::block_number();

    let mut eff_type = *type_id;
    let mut prev_label_buf = [0u8; MAX_HFS_LABEL_LEN];
    let mut prev_label_len = 0usize;

    let idx = if existing_plus_one > 0 {
        let i = existing_plus_one - 1;
        let itm_k = hfs_item_key(ns_id, i);
        let mut old_buf = [0u8; MAX_HFS_REC_BYTES];
        let old_n = storage::get_into(itm_k.as_slice(), &mut old_buf).unwrap_or(0);
        if old_n >= FIXED_HFS_REC_HDR {
            if eff_type == [0u8; 32] {
                eff_type.copy_from_slice(&old_buf[21..53]);
            }
            if label.is_empty() {
                let l_len = u16::from_be_bytes([old_buf[81], old_buf[82]]) as usize;
                let safe_l = l_len
                    .min(MAX_HFS_LABEL_LEN)
                    .min(old_n.saturating_sub(FIXED_HFS_REC_HDR));
                prev_label_buf[..safe_l]
                    .copy_from_slice(&old_buf[FIXED_HFS_REC_HDR..FIXED_HFS_REC_HDR + safe_l]);
                prev_label_len = safe_l;
            }
        }
        i
    } else {
        let ck = hfs_count_key(ns_id);
        let cnt = storage::get_u64(ck.as_slice());
        if cnt >= MAX_TOTAL_HFS_ENTRIES {
            return Err(-30);
        }
        storage::set_u64(ck.as_slice(), cnt + 1);
        storage::set_u64(ik_lookup.as_slice(), cnt + 1);
        cnt
    };

    let eff_label: &[u8] = if !label.is_empty() {
        label
    } else {
        &prev_label_buf[..prev_label_len]
    };

    let mut rec_buf = [0u8; MAX_HFS_REC_BYTES];
    let rec_len = pack_hfs_record(
        status,
        hfs_addr,
        &eff_type,
        now,
        actor,
        eff_label,
        &mut rec_buf,
    );
    let itm_k = hfs_item_key(ns_id, idx);
    storage::set(itm_k.as_slice(), &rec_buf[..rec_len]);

    let sk = hfs_status_key(ns_id, hfs_addr);
    storage::set_u64(sk.as_slice(), status as u64);

    Ok((idx, eff_type))
}

fn promote_pending_hfs_if_any(target: &[u8; 20]) {
    if get_hfs_status_ns(None, target) == HFS_STATUS_PENDING && has_deployed_wasm(target) {
        let caller = context::msg_sender();
        if let Ok((_, eff_type)) =
            upsert_hfs_record_ns(None, target, &[0u8; 32], HFS_STATUS_WHITELISTED, &caller, &[])
        {
            events::emit(
                &[HFS_ASSOC_UPDATED, addr_topic(target), eff_type],
                &(HFS_STATUS_WHITELISTED as u64).to_be_bytes(),
            );
        }
    }
}

/// Outbound execution firewall + automatic `PENDING -> WHITELISTED` promotion when an authorized
/// Identity owner/delegate actively invokes a subroutine.
fn guard_and_promote_outbound_hfs(target: &[u8; 20]) -> Result<(), i32> {
    let st = get_hfs_status_ns(None, target);
    if st == HFS_STATUS_SPAM {
        return Err(-29); // Blocked by Identity's on-chain Spam HFS firewall!
    }
    promote_pending_hfs_if_any(target);
    Ok(())
}

fn get_person_type_internal() -> u64 {
    if storage::get_u64(KEY_INIT) != 1 {
        return 0;
    }
    let pt = storage::get_u64(KEY_PERSON_TYPE);
    if pt == 0 {
        PERSON_TYPE_NATURAL
    } else {
        pt
    }
}

fn get_lifecycle_state_internal() -> u64 {
    if storage::get_u64(KEY_INIT) != 1 {
        return IDENTITY_STATE_UNINITIALIZED;
    }
    if get_person_type_internal() == PERSON_TYPE_CORPORATE {
        let chr = storage::get_address(KEY_CORP_CHARTER).unwrap_or([0u8; 20]);
        if chr == [0u8; 20] {
            return IDENTITY_STATE_PENDING_TAKEOVER;
        }
        let act_cd = CallEncoder::<16>::new(const { selector("isActive()") });
        if matches!(call::static_call_bool(&chr, act_cd.as_slice()), Ok(true)) {
            IDENTITY_STATE_ACTIVE
        } else {
            IDENTITY_STATE_PENDING_TAKEOVER
        }
    } else {
        let st = storage::get_u64(KEY_LIFECYCLE_STATE);
        if st == 0 {
            IDENTITY_STATE_ACTIVE
        } else {
            st
        }
    }
}

fn is_identity_active() -> bool {
    get_lifecycle_state_internal() == IDENTITY_STATE_ACTIVE
}

fn corp_key_seal_key(officer: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"id:corp:kseal:")
        .push(officer)
}

fn is_legacy_owner_eoa(actor: &[u8; 20]) -> bool {
    if storage::get_u64(KEY_INIT) != 1 || !is_identity_active() || *actor == [0u8; 20] {
        return false;
    }
    storage::get_address(KEY_OWNER) == Some(*actor)
}

fn is_owner_eoa(actor: &[u8; 20]) -> bool {
    if storage::get_u64(KEY_INIT) != 1 || !is_identity_active() || *actor == [0u8; 20] {
        return false;
    }
    if get_person_type_internal() == PERSON_TYPE_CORPORATE {
        let chr = storage::get_address(KEY_CORP_CHARTER).unwrap_or([0u8; 20]);
        return chr != [0u8; 20] && *actor == chr;
    }
    if *actor == context::self_address() {
        return storage::get_u64(KEY_PASSKEY_ADMIN_ACTIVE) == 1;
    }
    if count_active_passkeys() > 0 {
        return false;
    }
    is_legacy_owner_eoa(actor)
}

fn check_owner(actor: &[u8; 20]) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if !is_identity_active() {
        return Err(ERR_IDENTITY_PENDING_TAKEOVER);
    }
    if is_owner_eoa(actor) {
        Ok(())
    } else if count_active_passkeys() > 0 {
        Err(ERR_PASSKEY_CUSTODY_LOCKED)
    } else {
        Err(-21)
    }
}

fn is_actor_authorized(actor: &[u8; 20]) -> bool {
    if storage::get_u64(KEY_INIT) != 1 || !is_identity_active() {
        return false;
    }
    if is_owner_eoa(actor) {
        return true;
    }
    let dk = delegate_key(actor);
    if storage::get_u64(dk.as_slice()) == 1 {
        return true;
    }
    // Note: For `PERSON_TYPE_CORPORATE`, custody is strictly gated through its owning
    // `CorporateCharter` (`is_owner_eoa(actor)` -> `*actor == chr`), so every corporate action
    // MUST flow `Director/Officer Persona -> CorporateCharter -> Corporate Identity -> Target HFS`.
    false
}

fn require_authorized() -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if !is_identity_active() {
        return Err(ERR_IDENTITY_PENDING_TAKEOVER);
    }
    let caller = context::msg_sender();
    if is_actor_authorized(&caller) {
        Ok(())
    } else {
        Err(-21)
    }
}

fn stamp_auth_approval(auth_obj: &[u8; 20]) {
    let now = context::block_number();
    let sk = auth_stamp_key(auth_obj);
    storage::set_u64(sk.as_slice(), now.saturating_add(1));
    events::emit(&[AUTH_SIGNED, addr_topic(auth_obj)], &now.to_be_bytes());
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-22); // already initialized
    }
    let owner = args.address(0).ok_or(-3)?;
    let handle_str = args.dynamic_bytes(1).ok_or(-3)?;
    if owner == [0u8; 20] || handle_str.is_empty() || handle_str.len() > 64 {
        return Err(-23);
    }

    storage::set_address(KEY_OWNER, &owner);
    storage::set(KEY_HANDLE, handle_str);
    storage::set(KEY_NICKNAME, handle_str);
    storage::set_u64(KEY_INIT, 1);

    events::emit(&[IDENTITY_INITIALIZED, addr_topic(&owner)], handle_str);
    Ok(())
}

fn handle_initialize_with_nickname(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-22); // already initialized
    }
    let owner = args.address(0).ok_or(-3)?;
    let handle_str = args.dynamic_bytes(1).ok_or(-3)?;
    let nick_str = args.dynamic_bytes(2).ok_or(-3)?;
    if owner == [0u8; 20]
        || handle_str.is_empty()
        || handle_str.len() > 64
        || nick_str.is_empty()
        || nick_str.len() > 32
    {
        return Err(-23);
    }

    storage::set_address(KEY_OWNER, &owner);
    storage::set(KEY_HANDLE, handle_str);
    storage::set(KEY_NICKNAME, nick_str);
    storage::set_u64(KEY_INIT, 1);

    events::emit(&[IDENTITY_INITIALIZED, addr_topic(&owner)], handle_str);
    events::emit(&[NICKNAME_UPDATED, addr_topic(&owner)], nick_str);
    Ok(())
}

fn validate_ed25519_prime_point(pt: &[u8; 32]) -> Result<(), i32> {
    if *pt == [0u8; 32] || *pt == IDENTITY_POINT_BYTES {
        return Err(-23);
    }
    let zero_sc = [0u8; 32];
    match ec_elgamal_lincomb(&SCALAR_ONE_BYTES, pt, &zero_sc, &IDENTITY_POINT_BYTES) {
        Some(chk) if chk == *pt => Ok(()),
        _ => Err(-23),
    }
}

fn store_validated_encryption_keys(
    owner: &[u8; 20],
    secp_pub64: &[u8],
    ed_pub32: &[u8; 32],
) -> Result<(), i32> {
    if secp_pub64.len() != 64 || secp_pub64.iter().all(|&b| b == 0) {
        return Err(-23);
    }
    validate_ed25519_prime_point(ed_pub32)?;
    storage::set(KEY_SECP_PUB64, secp_pub64);
    storage::set(KEY_ED_PUB32, ed_pub32);
    events::emit(
        &[ENCRYPTION_KEYS_UPDATED, addr_topic(owner), *ed_pub32],
        secp_pub64,
    );
    Ok(())
}

fn handle_initialize_with_keys(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(-21);
    }
    let owner = args.address(0).ok_or(-3)?;
    let handle_str = args.dynamic_bytes(1).ok_or(-3)?;
    let nick_str = args.dynamic_bytes(2).ok_or(-3)?;
    let secp_pub64 = args.dynamic_bytes(3).ok_or(-3)?;
    let ed_pub32 = args.bytes32(4).ok_or(-3)?;
    if owner == [0u8; 20]
        || handle_str.is_empty()
        || handle_str.len() > 64
        || nick_str.is_empty()
        || nick_str.len() > 32
    {
        return Err(-23);
    }
    store_validated_encryption_keys(&owner, secp_pub64, &ed_pub32)?;

    storage::set_address(KEY_OWNER, &owner);
    storage::set(KEY_HANDLE, handle_str);
    storage::set(KEY_NICKNAME, nick_str);
    storage::set_u64(KEY_INIT, 1);

    events::emit(&[IDENTITY_INITIALIZED, addr_topic(&owner)], handle_str);
    events::emit(&[NICKNAME_UPDATED, addr_topic(&owner)], nick_str);
    Ok(())
}

fn handle_set_encryption_keys(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;
    let secp_pub64 = args.dynamic_bytes(0).ok_or(-3)?;
    let ed_pub32 = args.bytes32(1).ok_or(-3)?;
    let owner = storage::get_address(KEY_OWNER).unwrap_or([0u8; 20]);
    store_validated_encryption_keys(&owner, secp_pub64, &ed_pub32)?;
    ret::write_bool(true);
    Ok(())
}

fn handle_set_nickname(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let nick_str = args.dynamic_bytes(0).ok_or(-3)?;
    if nick_str.is_empty() || nick_str.len() > 32 {
        return Err(-23);
    }
    storage::set(KEY_NICKNAME, nick_str);
    let owner = storage::get_address(KEY_OWNER).unwrap_or([0u8; 20]);
    events::emit(&[NICKNAME_UPDATED, addr_topic(&owner)], nick_str);
    ret::write_bool(true);
    Ok(())
}

fn store_contact_fields_internal(
    owner: &[u8; 20],
    full_name: &[u8],
    billing_addr: &[u8],
    shipping_addr: &[u8],
) -> Result<(), i32> {
    if full_name.len() > MAX_PROFILE_FIELD_LEN
        || billing_addr.len() > MAX_PROFILE_FIELD_LEN
        || shipping_addr.len() > MAX_PROFILE_FIELD_LEN
    {
        return Err(-23);
    }
    storage::set(KEY_FULL_NAME, full_name);
    storage::set(KEY_BILLING_ADDR, billing_addr);
    storage::set(KEY_SHIPPING_ADDR, shipping_addr);
    let mut digest_in = [0u8; 96];
    digest_in[0..32].copy_from_slice(&hps_sdk::crypto::keccak256_host(full_name));
    digest_in[32..64].copy_from_slice(&hps_sdk::crypto::keccak256_host(billing_addr));
    digest_in[64..96].copy_from_slice(&hps_sdk::crypto::keccak256_host(shipping_addr));
    let commit = hps_sdk::crypto::keccak256_host(&digest_in);
    events::emit(&[PROFILE_DETAILS_UPDATED, addr_topic(owner), commit], &[]);
    Ok(())
}

fn handle_initialize_with_profile(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(-21);
    }
    let owner = args.address(0).ok_or(-3)?;
    let handle_str = args.dynamic_bytes(1).ok_or(-3)?;
    let nick_str = args.dynamic_bytes(2).ok_or(-3)?;
    let secp_pub64 = args.dynamic_bytes(3).ok_or(-3)?;
    let ed_pub32 = args.bytes32(4).ok_or(-3)?;
    let full_name = args.dynamic_bytes(5).ok_or(-3)?;
    let billing_addr = args.dynamic_bytes(6).ok_or(-3)?;
    let shipping_addr = args.dynamic_bytes(7).ok_or(-3)?;
    if owner == [0u8; 20]
        || handle_str.is_empty()
        || handle_str.len() > 64
        || nick_str.is_empty()
        || nick_str.len() > 32
    {
        return Err(-23);
    }
    store_validated_encryption_keys(&owner, secp_pub64, &ed_pub32)?;
    storage::set_address(KEY_OWNER, &owner);
    storage::set(KEY_HANDLE, handle_str);
    storage::set(KEY_NICKNAME, nick_str);
    store_contact_fields_internal(&owner, full_name, billing_addr, shipping_addr)?;
    storage::set_u64(KEY_INIT, 1);

    events::emit(&[IDENTITY_INITIALIZED, addr_topic(&owner)], handle_str);
    events::emit(&[NICKNAME_UPDATED, addr_topic(&owner)], nick_str);
    Ok(())
}

fn handle_set_profile(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let nick_str = args.dynamic_bytes(0).ok_or(-3)?;
    let full_name = args.dynamic_bytes(1).ok_or(-3)?;
    let billing_addr = args.dynamic_bytes(2).ok_or(-3)?;
    let shipping_addr = args.dynamic_bytes(3).ok_or(-3)?;
    if nick_str.is_empty() || nick_str.len() > 32 {
        return Err(-23);
    }
    let owner = storage::get_address(KEY_OWNER).unwrap_or([0u8; 20]);
    storage::set(KEY_NICKNAME, nick_str);
    events::emit(&[NICKNAME_UPDATED, addr_topic(&owner)], nick_str);
    store_contact_fields_internal(&owner, full_name, billing_addr, shipping_addr)?;
    ret::write_bool(true);
    Ok(())
}

/// Atomically updates `nickname` + sealed contact fields AND invokes
/// `UniqueIdentityRegistry.syncMyNickname(reservationSig)` in one Wasmtime frame so any
/// duplicate/reserved nickname rejection (`-57`/`-58`) rolls back `KEY_NICKNAME` too.
fn handle_set_profile_and_sync(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let nick_str = args.dynamic_bytes(0).ok_or(-3)?;
    let full_name = args.dynamic_bytes(1).ok_or(-3)?;
    let billing_addr = args.dynamic_bytes(2).ok_or(-3)?;
    let shipping_addr = args.dynamic_bytes(3).ok_or(-3)?;
    let unique_id_reg = args.address(4).ok_or(-3)?;
    let reservation_sig = args.dynamic_bytes(5).ok_or(-3)?;
    if nick_str.is_empty() || nick_str.len() > 32 || reservation_sig.len() > 65 {
        return Err(-23);
    }
    let self_addr = context::self_address();
    if unique_id_reg == self_addr {
        return Err(-23);
    }
    let mut res_sig_buf = [0u8; 65];
    let res_sig_len = reservation_sig.len();
    if res_sig_len > 0 {
        res_sig_buf[..res_sig_len].copy_from_slice(reservation_sig);
    }

    let owner = storage::get_address(KEY_OWNER).unwrap_or([0u8; 20]);
    storage::set(KEY_NICKNAME, nick_str);
    events::emit(&[NICKNAME_UPDATED, addr_topic(&owner)], nick_str);
    store_contact_fields_internal(&owner, full_name, billing_addr, shipping_addr)?;

    if unique_id_reg != [0u8; 20] {
        guard_and_promote_outbound_hfs(&unique_id_reg)?;
        let sync_cd = CallEncoder::<256>::new(const { selector("syncMyNickname(bytes)") })
            .push_u64(32)
            .push_dynamic_bytes_tail(&res_sig_buf[..res_sig_len]);
        let _ = call::call_raw(&unique_id_reg, sync_cd.as_slice())?;
        promote_pending_hfs_if_any(&unique_id_reg);
        events::emit(
            &[EXECUTED_CALL, addr_topic(&unique_id_reg)],
            &const { selector("syncMyNickname(bytes)") },
        );
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_set_contact_details(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let full_name = args.dynamic_bytes(0).ok_or(-3)?;
    let billing_addr = args.dynamic_bytes(1).ok_or(-3)?;
    let shipping_addr = args.dynamic_bytes(2).ok_or(-3)?;
    let owner = storage::get_address(KEY_OWNER).unwrap_or([0u8; 20]);
    store_contact_fields_internal(&owner, full_name, billing_addr, shipping_addr)?;
    ret::write_bool(true);
    Ok(())
}

fn handle_set_full_name(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let full_name = args.dynamic_bytes(0).ok_or(-3)?;
    if full_name.len() > MAX_PROFILE_FIELD_LEN {
        return Err(-23);
    }
    storage::set(KEY_FULL_NAME, full_name);
    ret::write_bool(true);
    Ok(())
}

fn handle_set_billing_address(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let billing_addr = args.dynamic_bytes(0).ok_or(-3)?;
    if billing_addr.len() > MAX_PROFILE_FIELD_LEN {
        return Err(-23);
    }
    storage::set(KEY_BILLING_ADDR, billing_addr);
    ret::write_bool(true);
    Ok(())
}

fn handle_set_shipping_address(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let shipping_addr = args.dynamic_bytes(0).ok_or(-3)?;
    if shipping_addr.len() > MAX_PROFILE_FIELD_LEN {
        return Err(-23);
    }
    storage::set(KEY_SHIPPING_ADDR, shipping_addr);
    ret::write_bool(true);
    Ok(())
}

fn handle_set_delegate(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;

    let delegate = args.address(0).ok_or(-3)?;
    let allowed = args.bool(1).ok_or(-3)?;
    if delegate == [0u8; 20] {
        return Err(-23);
    }

    let dk = delegate_key(&delegate);
    storage::set_u64(dk.as_slice(), if allowed { 1 } else { 0 });
    events::emit(
        &[DELEGATE_UPDATED, addr_topic(&delegate)],
        &[u8::from(allowed)],
    );
    ret::write_bool(true);
    Ok(())
}

/// Universal Identity call gateway (`msg.sender` inside `target` becomes `self_address()`).
fn handle_execute(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let target = args.address(0).ok_or(-3)?;
    let sub_cd = args.dynamic_bytes(1).ok_or(-3)?;
    if sub_cd.len() < 4 {
        return Err(-25);
    }
    if target == context::self_address() {
        return Err(ERR_SELF_CALL_FORBIDDEN);
    }
    if get_person_type_internal() == PERSON_TYPE_CORPORATE {
        let chr = storage::get_address(KEY_CORP_CHARTER).unwrap_or([0u8; 20]);
        if target == chr {
            // Prevent a single corporate officer from masquerading as the Body Corporate itself
            // to mutate its own CorporateCharter without a formal `executeWithCharterAuth` resolution.
            return Err(ERR_CHARTER_BYPASS_FORBIDDEN);
        }
    }
    guard_and_promote_outbound_hfs(&target)?;

    let sel = [sub_cd[0], sub_cd[1], sub_cd[2], sub_cd[3]];
    if sel == const { selector("approve()") }
        || sel == const { selector("approveAndFinalize()") }
        || sel == const { selector("placeBuyOrder(uint64,uint64)") }
        || sel == const { selector("placeSellOrder(uint64,uint64)") }
    {
        stamp_auth_approval(&target);
    }

    let out = call::call_raw(&target, sub_cd)?;
    ret::write(out);
    // If `target` called `notifyHfsAssociation` during `call_raw`, auto-promote `PENDING -> WHITELISTED`!
    promote_pending_hfs_if_any(&target);
    events::emit(&[EXECUTED_CALL, addr_topic(&target)], &sel);
    Ok(())
}

/// All-or-nothing multi-HFS subcall executor (`msg.sender` inside every callee is `self_address()`).
/// Wire format of `packed_calls`: `[count: u16 BE]` followed by `count` (`1..=16`) entries of
/// `[target: 20B][cd_len: u32 BE][calldata: cd_len bytes]`.
fn execute_batch_internal(
    packed_calls: &[u8],
    allow_self: bool,
    forbid_charter_bypass: bool,
) -> Result<(), i32> {
    if packed_calls.len() < 2 {
        return Err(-23);
    }
    let count = u16::from_be_bytes([packed_calls[0], packed_calls[1]]) as usize;
    if count == 0 || count > MAX_EXEC_BATCH_CALLS {
        return Err(-23);
    }
    let self_addr = context::self_address();
    let corp_chr = if forbid_charter_bypass && get_person_type_internal() == PERSON_TYPE_CORPORATE {
        storage::get_address(KEY_CORP_CHARTER).unwrap_or([0u8; 20])
    } else {
        [0u8; 20]
    };

    let mut scan = 2usize;
    let mut idx = 0usize;
    while idx < count {
        if scan + 24 > packed_calls.len() {
            return Err(-23);
        }
        let mut target = [0u8; 20];
        target.copy_from_slice(&packed_calls[scan..scan + 20]);
        let cd_len = u32::from_be_bytes([
            packed_calls[scan + 20],
            packed_calls[scan + 21],
            packed_calls[scan + 22],
            packed_calls[scan + 23],
        ]) as usize;
        if cd_len < 4 || scan + 24 + cd_len > packed_calls.len() || target == [0u8; 20] {
            return Err(-25);
        }
        if target == self_addr && !allow_self {
            return Err(ERR_SELF_CALL_FORBIDDEN);
        }
        if forbid_charter_bypass && corp_chr != [0u8; 20] && target == corp_chr {
            return Err(ERR_CHARTER_BYPASS_FORBIDDEN);
        }
        scan += 24 + cd_len;
        idx += 1;
    }
    if scan != packed_calls.len() {
        return Err(-23);
    }

    let mut pos = 2usize;
    let mut i = 0usize;
    while i < count {
        let mut target = [0u8; 20];
        target.copy_from_slice(&packed_calls[pos..pos + 20]);
        let cd_len = u32::from_be_bytes([
            packed_calls[pos + 20],
            packed_calls[pos + 21],
            packed_calls[pos + 22],
            packed_calls[pos + 23],
        ]) as usize;
        let sub_cd = &packed_calls[pos + 24..pos + 24 + cd_len];
        pos += 24 + cd_len;

        let is_self = target == self_addr;
        if !is_self {
            guard_and_promote_outbound_hfs(&target)?;
        }
        let sel = [sub_cd[0], sub_cd[1], sub_cd[2], sub_cd[3]];
        if !is_self
            && (sel == const { selector("approve()") }
                || sel == const { selector("approveAndFinalize()") }
                || sel == const { selector("placeBuyOrder(uint64,uint64)") }
                || sel == const { selector("placeSellOrder(uint64,uint64)") })
        {
            stamp_auth_approval(&target);
        }

        if is_self {
            storage::set_u64(KEY_PASSKEY_ADMIN_ACTIVE, 1);
        }
        let call_res = call::call_raw(&target, sub_cd);
        if is_self {
            storage::set_u64(KEY_PASSKEY_ADMIN_ACTIVE, 0);
        }
        let out = call_res?;
        if i + 1 == count {
            ret::write(out);
        }
        if !is_self {
            promote_pending_hfs_if_any(&target);
        }
        events::emit(&[EXECUTED_CALL, addr_topic(&target)], &sel);
        i += 1;
    }
    Ok(())
}

fn handle_execute_batch(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let packed_calls = args.dynamic_bytes(0).ok_or(-3)?;
    execute_batch_internal(packed_calls, false, true)
}

fn handle_execute_batch_and_associate(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let caller = context::msg_sender();
    let packed_calls = args.dynamic_bytes(0).ok_or(-3)?;
    let packed_assocs = args.dynamic_bytes(1).ok_or(-3)?;
    execute_batch_internal(packed_calls, false, true)?;
    if !packed_assocs.is_empty() {
        let _ = apply_batch_ns(None, packed_assocs, &caller)?;
    }
    Ok(())
}

fn handle_init_constitution_auth(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    let registry = args.address(1).ok_or(-3)?;
    let constitution = args.address(2).ok_or(-3)?;
    let target_hps = args.address(3).ok_or(-3)?;
    let policy_id = args.bytes32(4).ok_or(-3)?;
    let action_hash = args.bytes32(5).ok_or(-3)?;
    guard_and_promote_outbound_hfs(&constitution)?;
    guard_and_promote_outbound_hfs(&target_hps)?;

    let sub_cd = CallEncoder::<192>::new(const { selector("initializeFromConstitution(address,address,address,bytes32,bytes32)") })
    .push_address(&registry)
    .push_address(&constitution)
    .push_address(&target_hps)
    .push_bytes32(&policy_id)
    .push_bytes32(&action_hash);

    let ok = call::call_bool(&auth_obj, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_init_oracle_auth(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    let registry = args.address(1).ok_or(-3)?;
    let oracle_id = args.address(2).ok_or(-3)?;
    let target_hps = args.address(3).ok_or(-3)?;
    let action_hash = args.bytes32(4).ok_or(-3)?;
    let expiry_blocks = args.u64(5).ok_or(-3)?;

    let sub_cd = CallEncoder::<192>::new(const { selector("initializeOracle(address,address,address,bytes32,uint64)") })
    .push_address(&registry)
    .push_address(&oracle_id)
    .push_address(&target_hps)
    .push_bytes32(&action_hash)
    .push_u64(expiry_blocks);

    let ok = call::call_bool(&auth_obj, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_approve_auth(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    stamp_auth_approval(&auth_obj);
    let sub_cd = CallEncoder::<16>::new(const { selector("approve()") });
    let stages_done = call::call_bool(&auth_obj, sub_cd.as_slice())?;
    ret::write_bool(stages_done);
    Ok(())
}

fn handle_approve_and_finalize_auth(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    stamp_auth_approval(&auth_obj);
    let sub_cd = CallEncoder::<16>::new(const { selector("approveAndFinalize()") });
    let finalized = call::call_bool(&auth_obj, sub_cd.as_slice())?;
    ret::write_bool(finalized);
    Ok(())
}

fn handle_finalize_auth(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    let sub_cd = CallEncoder::<16>::new(const { selector("finalize()") });
    let ok = call::call_bool(&auth_obj, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_init_transfer_auction(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    let registry = args.address(1).ok_or(-3)?;
    let constitution = args.address(2).ok_or(-3)?;
    let target_ledger = args.address(3).ok_or(-3)?;

    let sub_cd = CallEncoder::<128>::new(const { selector("initializeTransferAuction(address,address,address)") })
    .push_address(&registry)
    .push_address(&constitution)
    .push_address(&target_ledger);

    let ok = call::call_bool(&auth_obj, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_place_buy_order(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    let price = args.u64(1).ok_or(-3)?;
    let quantity = args.u64(2).ok_or(-3)?;

    stamp_auth_approval(&auth_obj);
    let sub_cd = CallEncoder::<96>::new(const { selector("placeBuyOrder(uint64,uint64)") })
        .push_u64(price)
        .push_u64(quantity);
    let order_idx = call::call_u64(&auth_obj, sub_cd.as_slice())?;
    ret::write_u64_word(order_idx);
    Ok(())
}

fn handle_place_sell_order(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    let price = args.u64(1).ok_or(-3)?;
    let quantity = args.u64(2).ok_or(-3)?;

    stamp_auth_approval(&auth_obj);
    let sub_cd = CallEncoder::<96>::new(const { selector("placeSellOrder(uint64,uint64)") })
        .push_u64(price)
        .push_u64(quantity);
    let order_idx = call::call_u64(&auth_obj, sub_cd.as_slice())?;
    ret::write_u64_word(order_idx);
    Ok(())
}

fn handle_settle_transfer_auction(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let ledger = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;

    let sub_cd = CallEncoder::<64>::new(const { selector("settleTransferAuction(address)") })
        .push_address(&auth_obj);
    let out = call::call_raw(&ledger, sub_cd.as_slice())?;
    ret::write(out);
    Ok(())
}

fn handle_cancel_buy_order(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    let order_index = args.u64(1).ok_or(-3)?;

    let sub_cd =
        CallEncoder::<64>::new(const { selector("cancelBuyOrder(uint64)") }).push_u64(order_index);
    let out = call::call_raw(&auth_obj, sub_cd.as_slice())?;
    ret::write(out);
    Ok(())
}

fn handle_place_buy_order_via_sc(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let share_capital = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    let price = args.u64(2).ok_or(-3)?;
    let quantity = args.u64(3).ok_or(-3)?;

    stamp_auth_approval(&auth_obj);
    let sub_cd = CallEncoder::<128>::new(const { selector("placeBuyOrder(address,uint64,uint64)") })
        .push_address(&auth_obj)
        .push_u64(price)
        .push_u64(quantity);
    let order_idx = call::call_u64(&share_capital, sub_cd.as_slice())?;
    ret::write_u64_word(order_idx);
    Ok(())
}

fn handle_cancel_buy_order_via_sc(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let share_capital = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    let order_index = args.u64(2).ok_or(-3)?;

    let sub_cd = CallEncoder::<96>::new(const { selector("cancelBuyOrder(address,uint64)") })
        .push_address(&auth_obj)
        .push_u64(order_index);
    let refunded = call::call_u64(&share_capital, sub_cd.as_slice())?;
    ret::write_u64_word(refunded);
    Ok(())
}

fn handle_place_sell_order_via_sc(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let share_capital = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    let price = args.u64(2).ok_or(-3)?;
    let quantity = args.u64(3).ok_or(-3)?;

    stamp_auth_approval(&auth_obj);
    let sub_cd = CallEncoder::<128>::new(const { selector("placeSellOrder(address,uint64,uint64)") })
        .push_address(&auth_obj)
        .push_u64(price)
        .push_u64(quantity);
    let order_idx = call::call_u64(&share_capital, sub_cd.as_slice())?;
    ret::write_u64_word(order_idx);
    Ok(())
}

fn handle_settle_auction_via_sc(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let share_capital = args.address(0).ok_or(-3)?;
    let share_ledger = args.address(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let sub_cd = CallEncoder::<96>::new(const {
        selector("settleShareTransferAuction(address,address)")
    })
    .push_address(&share_ledger)
    .push_address(&auth_obj);
    let out = call::call_raw(&share_capital, sub_cd.as_slice())?;
    ret::write(out);
    Ok(())
}

fn handle_init_share_issuance(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let auth_obj = args.address(0).ok_or(-3)?;
    let registry = args.address(1).ok_or(-3)?;
    let charter = args.address(2).ok_or(-3)?;
    let share_ledger = args.address(3).ok_or(-3)?;
    let max_new_shares = args.u64(4).ok_or(-3)?;
    let min_issue_price = args.u64(5).ok_or(-3)?;

    let sub_cd = CallEncoder::<192>::new(const {
        selector("initializeShareIssuance(address,address,address,uint64,uint64)")
    })
    .push_address(&registry)
    .push_address(&charter)
    .push_address(&share_ledger)
    .push_u64(max_new_shares)
    .push_u64(min_issue_price);
    let ok = call::call_bool(&auth_obj, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_settle_issuance_via_sc(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let share_capital = args.address(0).ok_or(-3)?;
    let share_ledger = args.address(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let sub_cd =
        CallEncoder::<96>::new(const { selector("settleShareIssuance(address,address)") })
            .push_address(&share_ledger)
            .push_address(&auth_obj);
    let out = call::call_raw(&share_capital, sub_cd.as_slice())?;
    ret::write(out);
    Ok(())
}

fn handle_refund_failed_auction_via_sc(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let share_capital = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;

    let sub_cd =
        CallEncoder::<64>::new(const { selector("refundFailedAuction(address)") })
            .push_address(&auth_obj);
    let refunded = call::call_u64(&share_capital, sub_cd.as_slice())?;
    ret::write_u64_word(refunded);
    Ok(())
}

fn handle_transfer_bank_balance(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let bank_ledger = args.address(0).ok_or(-3)?;
    let to_payee = args.address(1).ok_or(-3)?;
    let amount = args.u64(2).ok_or(-3)?;

    let sub_cd = CallEncoder::<96>::new(const { selector("transferDirect(address,uint64)") })
        .push_address(&to_payee)
        .push_u64(amount);
    let ok = call::call_bool(&bank_ledger, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_set_share_escrow_account(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let share_capital = args.address(0).ok_or(-3)?;
    let bank_ledger = args.address(1).ok_or(-3)?;
    let escrow_account = args.address(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    let sub_cd = CallEncoder::<128>::new(const {
        selector("setShareEscrowAccount(address,address,address)")
    })
    .push_address(&bank_ledger)
    .push_address(&escrow_account)
    .push_address(&auth_obj);
    let ok = call::call_bool(&share_capital, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_set_operating_account(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let product_ledger = args.address(0).ok_or(-3)?;
    let bank_ledger = args.address(1).ok_or(-3)?;
    let rev_account = args.address(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    let sub_cd = CallEncoder::<128>::new(const {
        selector("setOperatingAccount(address,address,address)")
    })
    .push_address(&bank_ledger)
    .push_address(&rev_account)
    .push_address(&auth_obj);
    let ok = call::call_bool(&product_ledger, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_register_share_class(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let constitution = args.address(0).ok_or(-3)?;
    let share_ledger = args.address(1).ok_or(-3)?;
    let votes_per_share = args.u64(2).ok_or(-3)?;
    let conversion_numer = args.u64(3).ok_or(-3)?;
    let conversion_denom = args.u64(4).ok_or(-3)?;
    let super_auth = args.address(5).ok_or(-3)?;

    let sub_cd = CallEncoder::<192>::new(const {
        const { selector("registerShareClass(address,uint64,uint64,uint64,address)") }
    })
    .push_address(&share_ledger)
    .push_u64(votes_per_share)
    .push_u64(conversion_numer)
    .push_u64(conversion_denom)
    .push_address(&super_auth);
    let count = call::call_u64(&constitution, sub_cd.as_slice())?;
    ret::write_u64_word(count);
    Ok(())
}

fn handle_authorize_futures_underwriting(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let constitution = args.address(0).ok_or(-3)?;
    let futures_ledger = args.address(1).ok_or(-3)?;
    let underwrite_pct = args.u64(2).ok_or(-3)?;
    let super_auth = args.address(3).ok_or(-3)?;

    let sub_cd = CallEncoder::<128>::new(const {
        selector("authorizeFuturesUnderwriting(address,uint64,address)")
    })
    .push_address(&futures_ledger)
    .push_u64(underwrite_pct)
    .push_address(&super_auth);
    let cap = call::call_u64(&constitution, sub_cd.as_slice())?;
    ret::write_u64_word(cap);
    Ok(())
}

fn handle_underwrite_futures(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let constitution = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;

    let sub_cd = CallEncoder::<64>::new(const { selector("underwriteFutures(uint64)") })
        .push_u64(amount);
    let total_underwritten = call::call_u64(&constitution, sub_cd.as_slice())?;
    ret::write_u64_word(total_underwritten);
    Ok(())
}

fn handle_close_underwritten_futures(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let constitution = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;

    let sub_cd = CallEncoder::<64>::new(const { selector("closeUnderwrittenFutures(uint64)") })
        .push_u64(amount);
    let rem_underwritten = call::call_u64(&constitution, sub_cd.as_slice())?;
    ret::write_u64_word(rem_underwritten);
    Ok(())
}

fn handle_set_attached_dex(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let ledger = args.address(0).ok_or(-3)?;
    let dex_hps = args.address(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let sub_cd = CallEncoder::<96>::new(const { selector("setAttachedDex(address,address)") })
        .push_address(&dex_hps)
        .push_address(&auth_obj);
    let ok = call::call_bool(&ledger, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_dex_place_bid(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let dex_hps = args.address(0).ok_or(-3)?;
    let price = args.u64(1).ok_or(-3)?;
    let quantity = args.u64(2).ok_or(-3)?;

    let sub_cd = CallEncoder::<96>::new(const { selector("placeBid(uint64,uint64)") })
        .push_u64(price)
        .push_u64(quantity);
    let order_id = call::call_u64(&dex_hps, sub_cd.as_slice())?;
    ret::write_u64_word(order_id);
    Ok(())
}

fn handle_dex_place_ask(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let dex_hps = args.address(0).ok_or(-3)?;
    let price = args.u64(1).ok_or(-3)?;
    let quantity = args.u64(2).ok_or(-3)?;

    let sub_cd = CallEncoder::<96>::new(const { selector("placeAsk(uint64,uint64)") })
        .push_u64(price)
        .push_u64(quantity);
    let order_id = call::call_u64(&dex_hps, sub_cd.as_slice())?;
    ret::write_u64_word(order_id);
    Ok(())
}

fn handle_dex_cancel_order(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let dex_hps = args.address(0).ok_or(-3)?;
    let order_id = args.u64(1).ok_or(-3)?;

    let sub_cd = CallEncoder::<64>::new(const { selector("cancelOrder(uint64)") }).push_u64(order_id);
    let refunded = call::call_u64(&dex_hps, sub_cd.as_slice())?;
    ret::write_u64_word(refunded);
    Ok(())
}

fn handle_dex_match_block(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let dex_hps = args.address(0).ok_or(-3)?;

    let sub_cd = CallEncoder::<16>::new(const { selector("matchBlock()") });
    let out = call::call_raw(&dex_hps, sub_cd.as_slice())?;
    ret::write(out);
    Ok(())
}

fn handle_upsert_product(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let product_ledger = args.address(0).ok_or(-3)?;
    let product_id = args.bytes32(1).ok_or(-3)?;
    let units_available = args.u64(2).ok_or(-3)?;
    let latest_price = args.u64(3).ok_or(-3)?;
    let name = args.dynamic_bytes(4).ok_or(-3)?;
    let auth_obj = args.address(5).ok_or(-3)?;

    let sub_cd = CallEncoder::<256>::new(const {
        selector("upsertProduct(bytes32,uint64,uint64,bytes,address)")
    })
    .push_bytes32(&product_id)
    .push_u64(units_available)
    .push_u64(latest_price)
    .push_u64(160)
    .push_address(&auth_obj)
    .push_dynamic_bytes_tail(name);
    let ok = call::call_bool(&product_ledger, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_restock_product(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let product_ledger = args.address(0).ok_or(-3)?;
    let product_id = args.bytes32(1).ok_or(-3)?;
    let additional_units = args.u64(2).ok_or(-3)?;
    let new_price = args.u64(3).ok_or(-3)?;
    let auth_obj = args.address(4).ok_or(-3)?;

    let sub_cd = CallEncoder::<160>::new(const {
        const { selector("restockProduct(bytes32,uint64,uint64,address)") }
    })
    .push_bytes32(&product_id)
    .push_u64(additional_units)
    .push_u64(new_price)
    .push_address(&auth_obj);
    let new_units = call::call_u64(&product_ledger, sub_cd.as_slice())?;
    ret::write_u64_word(new_units);
    Ok(())
}

fn handle_set_product_price(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let product_ledger = args.address(0).ok_or(-3)?;
    let product_id = args.bytes32(1).ok_or(-3)?;
    let new_price = args.u64(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    let sub_cd = CallEncoder::<128>::new(const {
        const { selector("setProductPrice(bytes32,uint64,address)") }
    })
    .push_bytes32(&product_id)
    .push_u64(new_price)
    .push_address(&auth_obj);
    let ok = call::call_bool(&product_ledger, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_buy_product(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let product_ledger = args.address(0).ok_or(-3)?;
    let product_id = args.bytes32(1).ok_or(-3)?;
    let quantity = args.u64(2).ok_or(-3)?;

    let sub_cd = CallEncoder::<96>::new(const { selector("buyProduct(bytes32,uint64)") })
        .push_bytes32(&product_id)
        .push_u64(quantity);
    let sale_idx = call::call_u64(&product_ledger, sub_cd.as_slice())?;
    ret::write_u64_word(sale_idx);
    Ok(())
}

fn handle_issue_asset(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let ledger = args.address(0).ok_or(-3)?;
    let to_identity = args.address(1).ok_or(-3)?;
    let amount = args.u64(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    let sub_cd = CallEncoder::<128>::new(const { selector("issue(address,uint64,address)") })
        .push_address(&to_identity)
        .push_u64(amount)
        .push_address(&auth_obj);
    let new_bal = call::call_u64(&ledger, sub_cd.as_slice())?;
    ret::write_u64_word(new_bal);
    Ok(())
}

fn handle_cancel_asset(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let ledger = args.address(0).ok_or(-3)?;
    let from_identity = args.address(1).ok_or(-3)?;
    let amount = args.u64(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    let sub_cd = CallEncoder::<128>::new(const { selector("cancel(address,uint64,address)") })
        .push_address(&from_identity)
        .push_u64(amount)
        .push_address(&auth_obj);
    let new_bal = call::call_u64(&ledger, sub_cd.as_slice())?;
    ret::write_u64_word(new_bal);
    Ok(())
}

fn handle_transfer_asset(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let ledger = args.address(0).ok_or(-3)?;
    let from_identity = args.address(1).ok_or(-3)?;
    let to_identity = args.address(2).ok_or(-3)?;
    let amount = args.u64(3).ok_or(-3)?;
    let auth_obj = args.address(4).ok_or(-3)?;

    let sub_cd = CallEncoder::<160>::new(const { selector("transfer(address,address,uint64,address)") })
        .push_address(&from_identity)
        .push_address(&to_identity)
        .push_u64(amount)
        .push_address(&auth_obj);
    let ok = call::call_bool(&ledger, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_add_director(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let constitution = args.address(0).ok_or(-3)?;
    let new_director = args.address(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let sub_cd = CallEncoder::<96>::new(const { selector("addDirector(address,address)") })
        .push_address(&new_director)
        .push_address(&auth_obj);
    let new_count = call::call_u64(&constitution, sub_cd.as_slice())?;
    ret::write_u64_word(new_count);
    Ok(())
}

fn handle_remove_director(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let constitution = args.address(0).ok_or(-3)?;
    let director = args.address(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let sub_cd = CallEncoder::<96>::new(const { selector("removeDirector(address,address)") })
        .push_address(&director)
        .push_address(&auth_obj);
    let new_count = call::call_u64(&constitution, sub_cd.as_slice())?;
    ret::write_u64_word(new_count);
    Ok(())
}

fn handle_grant_role(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let constitution = args.address(0).ok_or(-3)?;
    let role_id = args.bytes32(1).ok_or(-3)?;
    let account = args.address(2).ok_or(-3)?;
    let board_auth = args.address(3).ok_or(-3)?;

    let sub_cd = CallEncoder::<128>::new(const { selector("grantRole(bytes32,address,address)") })
        .push_bytes32(&role_id)
        .push_address(&account)
        .push_address(&board_auth);
    let new_count = call::call_u64(&constitution, sub_cd.as_slice())?;
    ret::write_u64_word(new_count);
    Ok(())
}

fn handle_revoke_role(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let constitution = args.address(0).ok_or(-3)?;
    let role_id = args.bytes32(1).ok_or(-3)?;
    let account = args.address(2).ok_or(-3)?;
    let board_auth = args.address(3).ok_or(-3)?;

    let sub_cd = CallEncoder::<128>::new(const { selector("revokeRole(bytes32,address,address)") })
        .push_bytes32(&role_id)
        .push_address(&account)
        .push_address(&board_auth);
    let new_count = call::call_u64(&constitution, sub_cd.as_slice())?;
    ret::write_u64_word(new_count);
    Ok(())
}

fn handle_define_role(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let constitution = args.address(0).ok_or(-3)?;
    let role_id = args.bytes32(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let sub_cd = CallEncoder::<96>::new(const { selector("defineRole(bytes32,address)") })
        .push_bytes32(&role_id)
        .push_address(&auth_obj);
    let total_roles = call::call_u64(&constitution, sub_cd.as_slice())?;
    ret::write_u64_word(total_roles);
    Ok(())
}

fn handle_set_function_auth(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let charter = args.address(0).ok_or(-3)?;
    let target_hps = args.address(1).ok_or(-3)?;
    let fn_selector = args.bytes4(2).ok_or(-3)?;
    let policy_id = args.bytes32(3).ok_or(-3)?;
    let auth_obj = args.address(4).ok_or(-3)?;

    let sub_cd = CallEncoder::<160>::new(const {
        selector("setFunctionAuth(address,bytes4,bytes32,address)")
    })
    .push_address(&target_hps)
    .push_bytes4(&fn_selector)
    .push_bytes32(&policy_id)
    .push_address(&auth_obj);
    let ok = call::call_bool(&charter, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_authorize_module(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let charter = args.address(0).ok_or(-3)?;
    let module_hps = args.address(1).ok_or(-3)?;
    let capability = args.bytes32(2).ok_or(-3)?;
    let active = args.bool(3).ok_or(-3)?;
    let auth_obj = args.address(4).ok_or(-3)?;

    let sub_cd = CallEncoder::<160>::new(const {
        selector("authorizeModule(address,bytes32,bool,address)")
    })
    .push_address(&module_hps)
    .push_bytes32(&capability)
    .push_bool(active)
    .push_address(&auth_obj);
    let ok = call::call_bool(&charter, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_activate_charter(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let charter = args.address(0).ok_or(-3)?;
    let shareholder_auth = args.address(1).ok_or(-3)?;
    guard_and_promote_outbound_hfs(&charter)?;

    let sub_cd = CallEncoder::<64>::new(const { selector("activateCharter(address)") })
        .push_address(&shareholder_auth);
    let ok = call::call_bool(&charter, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_approve_asset(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let ledger = args.address(0).ok_or(-3)?;
    let spender = args.address(1).ok_or(-3)?;
    let amount = args.u64(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;
    guard_and_promote_outbound_hfs(&ledger)?;

    let sub_cd = CallEncoder::<128>::new(const { selector("approve(address,uint64,address)") })
        .push_address(&spender)
        .push_u64(amount)
        .push_address(&auth_obj);
    let ok = call::call_bool(&ledger, sub_cd.as_slice())?;
    if !ok {
        return Err(-24);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_identity_version(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(IDENTITY_ABI_VERSION);
    Ok(())
}

fn handle_set_hfs_association(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let caller = context::msg_sender();
    let hfs_addr = args.address(0).ok_or(-3)?;
    let type_id = args.bytes32(1).ok_or(-3)?;
    let status_u64 = args.u64(2).ok_or(-3)?;
    let label = args.dynamic_bytes(3).ok_or(-3)?;
    if status_u64 > u8::MAX as u64 {
        return Err(-26);
    }
    let status = status_u64 as u8;
    let (_, eff_type) = upsert_hfs_record_ns(None, &hfs_addr, &type_id, status, &caller, label)?;
    events::emit(
        &[HFS_ASSOC_UPDATED, addr_topic(&hfs_addr), eff_type],
        &(status as u64).to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

fn apply_batch_ns(
    ns_id: Option<&[u8; 20]>,
    packed: &[u8],
    actor: &[u8; 20],
) -> Result<u64, i32> {
    if packed.len() < 2 {
        return Err(-3);
    }
    let count = u16::from_be_bytes([packed[0], packed[1]]) as usize;
    if count > MAX_BATCH_ENTRIES {
        return Err(-30);
    }
    let mut pos = 2usize;
    let mut updated = 0u64;
    let mut i = 0usize;
    while i < count {
        if pos + 54 > packed.len() {
            return Err(-3);
        }
        let mut hfs_addr = [0u8; 20];
        hfs_addr.copy_from_slice(&packed[pos..pos + 20]);
        let mut type_id = [0u8; 32];
        type_id.copy_from_slice(&packed[pos + 20..pos + 52]);
        let status = packed[pos + 52];
        let l_len = packed[pos + 53] as usize;
        pos += 54;
        if pos + l_len > packed.len() {
            return Err(-3);
        }
        let label = &packed[pos..pos + l_len];
        pos += l_len;

        let (_, eff_type) = upsert_hfs_record_ns(ns_id, &hfs_addr, &type_id, status, actor, label)?;
        match ns_id {
            Some(sub) => {
                events::emit(
                    &[
                        DELEGATED_HFS_ASSOC_UPDATED,
                        addr_topic(sub),
                        addr_topic(&hfs_addr),
                        eff_type,
                    ],
                    &(status as u64).to_be_bytes(),
                );
            }
            None => {
                events::emit(
                    &[HFS_ASSOC_UPDATED, addr_topic(&hfs_addr), eff_type],
                    &(status as u64).to_be_bytes(),
                );
            }
        }
        updated += 1;
        i += 1;
    }
    Ok(updated)
}

fn handle_set_hfs_association_batch(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let caller = context::msg_sender();
    let packed = args.dynamic_bytes(0).ok_or(-3)?;
    let updated = apply_batch_ns(None, packed, &caller)?;
    ret::write_u64_word(updated);
    Ok(())
}

fn handle_notify_hfs_association(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let caller = context::msg_sender();
    let hfs_addr = args.address(0).ok_or(-3)?;
    let type_id = args.bytes32(1).ok_or(-3)?;
    let label = args.dynamic_bytes(2).ok_or(-3)?;

    if !has_deployed_wasm(&hfs_addr) {
        return Err(-28);
    }

    if is_actor_authorized(&caller) {
        let (_, eff_type) = upsert_hfs_record_ns(
            None,
            &hfs_addr,
            &type_id,
            HFS_STATUS_WHITELISTED,
            &caller,
            label,
        )?;
        events::emit(
            &[HFS_ASSOC_UPDATED, addr_topic(&hfs_addr), eff_type],
            &(HFS_STATUS_WHITELISTED as u64).to_be_bytes(),
        );
        ret::write_u64_word(HFS_STATUS_WHITELISTED as u64);
        return Ok(());
    }

    let cur = get_hfs_status_ns(None, &hfs_addr);
    if cur != HFS_STATUS_UNLISTED {
        // Never allow an external caller to overwrite owner's existing state!
        ret::write_u64_word(cur as u64);
        return Ok(());
    }

    let (_, eff_type) =
        upsert_hfs_record_ns(None, &hfs_addr, &type_id, HFS_STATUS_PENDING, &caller, label)?;
    events::emit(
        &[HFS_ASSOC_NOTIFIED, addr_topic(&hfs_addr), eff_type],
        &caller,
    );
    ret::write_u64_word(HFS_STATUS_PENDING as u64);
    Ok(())
}

fn handle_get_hfs_association_status(args: &CalldataReader) -> Result<(), i32> {
    let hfs_addr = args.address(0).ok_or(-3)?;
    ret::write_u64_word(get_hfs_status_ns(None, &hfs_addr) as u64);
    Ok(())
}

fn handle_is_hfs_whitelisted(args: &CalldataReader) -> Result<(), i32> {
    let hfs_addr = args.address(0).ok_or(-3)?;
    ret::write_bool(get_hfs_status_ns(None, &hfs_addr) == HFS_STATUS_WHITELISTED);
    Ok(())
}

fn handle_get_hfs_association_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_HFS_COUNT));
    Ok(())
}

fn write_hfs_slice_ns(ns_id: Option<&[u8; 20]>, offset: u64, limit: u64) {
    let safe_limit = limit.min(MAX_HFS_SLICE_LIMIT);
    let ck = hfs_count_key(ns_id);
    let total = storage::get_u64(ck.as_slice());

    let mut out = [0u8; HFS_SLICE_OUT_CAP];
    out[0..8].copy_from_slice(&total.to_be_bytes());

    let mut pos = 16usize;
    let mut returned = 0u64;
    let mut i = offset;
    let end = offset.saturating_add(safe_limit).min(total);
    let mut item_buf = [0u8; MAX_HFS_REC_BYTES];

    while i < end {
        let ik = hfs_item_key(ns_id, i);
        let n = storage::get_into(ik.as_slice(), &mut item_buf).unwrap_or(0);
        if n >= FIXED_HFS_REC_HDR && pos + 8 + n <= HFS_SLICE_OUT_CAP {
            out[pos..pos + 8].copy_from_slice(&i.to_be_bytes());
            pos += 8;
            out[pos..pos + n].copy_from_slice(&item_buf[..n]);
            pos += n;
            returned += 1;
        }
        i += 1;
    }

    out[8..16].copy_from_slice(&returned.to_be_bytes());
    ret::write(&out[..pos]);
}

fn handle_get_hfs_associations_slice(args: &CalldataReader) -> Result<(), i32> {
    let offset = args.u64(0).ok_or(-3)?;
    let limit = args.u64(1).ok_or(-3)?;
    write_hfs_slice_ns(None, offset, limit);
    Ok(())
}

// --- Delegated v1 Identity Extension Mode (`msg_sender()` = legacy v1 Identity HFS via `execute`) ---

fn require_caller_identity_hps() -> Result<[u8; 20], i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let caller = context::msg_sender();
    if !has_deployed_wasm(&caller) {
        return Err(-21);
    }
    Ok(caller)
}

fn handle_set_delegated_hfs_association(args: &CalldataReader) -> Result<(), i32> {
    let subject_id = require_caller_identity_hps()?;
    let hfs_addr = args.address(0).ok_or(-3)?;
    let type_id = args.bytes32(1).ok_or(-3)?;
    let status_u64 = args.u64(2).ok_or(-3)?;
    let label = args.dynamic_bytes(3).ok_or(-3)?;
    if status_u64 > u8::MAX as u64 {
        return Err(-26);
    }
    let status = status_u64 as u8;
    let (_, eff_type) =
        upsert_hfs_record_ns(Some(&subject_id), &hfs_addr, &type_id, status, &subject_id, label)?;
    events::emit(
        &[
            DELEGATED_HFS_ASSOC_UPDATED,
            addr_topic(&subject_id),
            addr_topic(&hfs_addr),
            eff_type,
        ],
        &(status as u64).to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_set_delegated_hfs_association_batch(args: &CalldataReader) -> Result<(), i32> {
    let subject_id = require_caller_identity_hps()?;
    let packed = args.dynamic_bytes(0).ok_or(-3)?;
    let updated = apply_batch_ns(Some(&subject_id), packed, &subject_id)?;
    ret::write_u64_word(updated);
    Ok(())
}

fn handle_notify_delegated_hfs_association(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let caller = context::msg_sender();
    let subject_id = args.address(0).ok_or(-3)?;
    let hfs_addr = args.address(1).ok_or(-3)?;
    let type_id = args.bytes32(2).ok_or(-3)?;
    let label = args.dynamic_bytes(3).ok_or(-3)?;

    if !has_deployed_wasm(&subject_id) || !has_deployed_wasm(&hfs_addr) {
        return Err(-28);
    }

    if caller == subject_id {
        let (_, eff_type) = upsert_hfs_record_ns(
            Some(&subject_id),
            &hfs_addr,
            &type_id,
            HFS_STATUS_WHITELISTED,
            &caller,
            label,
        )?;
        events::emit(
            &[
                DELEGATED_HFS_ASSOC_UPDATED,
                addr_topic(&subject_id),
                addr_topic(&hfs_addr),
                eff_type,
            ],
            &(HFS_STATUS_WHITELISTED as u64).to_be_bytes(),
        );
        ret::write_u64_word(HFS_STATUS_WHITELISTED as u64);
        return Ok(());
    }

    let cur = get_hfs_status_ns(Some(&subject_id), &hfs_addr);
    if cur != HFS_STATUS_UNLISTED {
        ret::write_u64_word(cur as u64);
        return Ok(());
    }

    let (_, eff_type) = upsert_hfs_record_ns(
        Some(&subject_id),
        &hfs_addr,
        &type_id,
        HFS_STATUS_PENDING,
        &caller,
        label,
    )?;
    events::emit(
        &[HFS_ASSOC_NOTIFIED, addr_topic(&hfs_addr), eff_type],
        &caller,
    );
    ret::write_u64_word(HFS_STATUS_PENDING as u64);
    Ok(())
}

fn handle_get_delegated_hfs_association_status(args: &CalldataReader) -> Result<(), i32> {
    let subject_id = args.address(0).ok_or(-3)?;
    let hfs_addr = args.address(1).ok_or(-3)?;
    ret::write_u64_word(get_hfs_status_ns(Some(&subject_id), &hfs_addr) as u64);
    Ok(())
}

fn handle_get_delegated_hfs_associations_slice(args: &CalldataReader) -> Result<(), i32> {
    let subject_id = args.address(0).ok_or(-3)?;
    let offset = args.u64(1).ok_or(-3)?;
    let limit = args.u64(2).ok_or(-3)?;
    write_hfs_slice_ns(Some(&subject_id), offset, limit);
    Ok(())
}

fn handle_owner(_args: &CalldataReader) -> Result<(), i32> {
    let owner = storage::get_address(KEY_OWNER).unwrap_or([0u8; 20]);
    ret::write_address(&owner);
    Ok(())
}

fn handle_is_authorized(args: &CalldataReader) -> Result<(), i32> {
    let actor = args.address(0).ok_or(-3)?;
    ret::write_bool(is_actor_authorized(&actor));
    Ok(())
}

fn handle_has_approved_auth(args: &CalldataReader) -> Result<(), i32> {
    let auth_obj = args.address(0).ok_or(-3)?;
    let sk = auth_stamp_key(&auth_obj);
    ret::write_bool(storage::get_u64(sk.as_slice()) > 0);
    Ok(())
}

fn handle_handle(_args: &CalldataReader) -> Result<(), i32> {
    match storage::get_ref(KEY_HANDLE) {
        Some(h) => ret::write_abi_bytes(h),
        None => ret::write_abi_bytes(&[]),
    }
    Ok(())
}

fn handle_nickname(_args: &CalldataReader) -> Result<(), i32> {
    if let Some(n) = storage::get_ref(KEY_NICKNAME) {
        ret::write_abi_bytes(n);
    } else if let Some(h) = storage::get_ref(KEY_HANDLE) {
        ret::write_abi_bytes(h);
    } else {
        ret::write_abi_bytes(&[]);
    }
    Ok(())
}

fn handle_full_name(_args: &CalldataReader) -> Result<(), i32> {
    match storage::get_ref(KEY_FULL_NAME) {
        Some(v) => ret::write_abi_bytes(v),
        None => ret::write_abi_bytes(&[]),
    }
    Ok(())
}

fn handle_billing_address(_args: &CalldataReader) -> Result<(), i32> {
    match storage::get_ref(KEY_BILLING_ADDR) {
        Some(v) => ret::write_abi_bytes(v),
        None => ret::write_abi_bytes(&[]),
    }
    Ok(())
}

fn handle_shipping_address(_args: &CalldataReader) -> Result<(), i32> {
    match storage::get_ref(KEY_SHIPPING_ADDR) {
        Some(v) => ret::write_abi_bytes(v),
        None => ret::write_abi_bytes(&[]),
    }
    Ok(())
}

fn handle_balance_in(args: &CalldataReader) -> Result<(), i32> {
    let ledger = args.address(0).ok_or(-3)?;
    let me = context::self_address();
    let sub_cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") }).push_address(&me);
    let bal = call::static_call_u64(&ledger, sub_cd.as_slice())?;
    ret::write_u64_word(bal);
    Ok(())
}

fn handle_encryption_keys(_args: &CalldataReader) -> Result<(), i32> {
    let mut out = [0u8; 96];
    let mut secp = [0u8; 64];
    if storage::get_into(KEY_SECP_PUB64, &mut secp) == Some(64) {
        out[0..64].copy_from_slice(&secp);
    }
    if let Some(ed) = storage::get_bytes32(KEY_ED_PUB32) {
        out[64..96].copy_from_slice(&ed);
    }
    ret::write(&out);
    Ok(())
}

fn handle_secp256k1_pubkey(_args: &CalldataReader) -> Result<(), i32> {
    let mut secp = [0u8; 64];
    let _ = storage::get_into(KEY_SECP_PUB64, &mut secp);
    ret::write(&secp);
    Ok(())
}

fn handle_ed25519_pubkey(_args: &CalldataReader) -> Result<(), i32> {
    let ed = storage::get_bytes32(KEY_ED_PUB32).unwrap_or([0u8; 32]);
    ret::write(&ed);
    Ok(())
}

fn handle_set_hybrid_kem_key(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;
    let kem_ek = args.dynamic_bytes(0).ok_or(-3)?;
    if kem_ek.len() != HYBRID_KEM_EK_LEN || kem_ek.iter().all(|&b| b == 0) {
        return Err(-23);
    }
    storage::set(KEY_HYBRID_KEM_EK, kem_ek);
    ret::write_bool(true);
    Ok(())
}

fn handle_hybrid_kem_pubkey(_args: &CalldataReader) -> Result<(), i32> {
    let mut ek = [0u8; HYBRID_KEM_EK_LEN];
    if storage::get_into(KEY_HYBRID_KEM_EK, &mut ek) == Some(HYBRID_KEM_EK_LEN) {
        ret::write(&ek);
    } else {
        ret::write(&[]);
    }
    Ok(())
}

fn handle_is_owner_device(args: &CalldataReader) -> Result<(), i32> {
    let actor = args.address(0).ok_or(-3)?;
    let ok = if count_active_passkeys() > 0 {
        actor != [0u8; 20] && storage::get_u64(delegate_key(&actor).as_slice()) == 1
    } else {
        is_legacy_owner_eoa(&actor)
    };
    ret::write_bool(ok);
    Ok(())
}

// ============================================================================
// Seedless Multi-Slot WebAuthn / FIDO2 NIST P-256 Passkey Custody (`Identity` v7)
// ============================================================================
//
// Per-slot binary layout (`id:pk:sl:<0..3>`, fixed 147B header + 60B PRF wrap + 1B lblLen + ..32B label = <= 240B):
//   [status:1][pk_len:1][pk:65][cred_id_hash:32][rp_id_hash:32][sign_count:4 BE]
//   [auth_flags:1][modality_tag:1][added_block:8 BE][prf_wrap_len:1][prf_wrapped_e2ee:60]
//   [lbl_len:1][label:..32]
//
// Packed `passkeyInitPacked` wire descriptor (`bytes`):
//   [pk_len:1 (33|64|65)][pk:pk_len][cred_id_hash:32][rp_id_hash:32][auth_flags:1][modality_tag:1]
//   [lbl_len:1 (<=32)][label:lbl_len][prf_len:1 (0|60)][prf_wrapped_e2ee:prf_len]

const FIXED_PK_SLOT_HDR: usize = 1 + 1 + 65 + 32 + 32 + 4 + 1 + 1 + 8 + 1 + PRF_WRAPPED_E2EE_LEN + 1; // 207B
const MAX_PK_SLOT_BYTES: usize = FIXED_PK_SLOT_HDR + MAX_DEV_LABEL_LEN; // 239B

#[derive(Clone, Copy)]
struct PasskeySlotRec {
    status: u8,
    pk_len: u8,
    pk_bytes: [u8; 65],
    cred_id_hash: [u8; 32],
    rp_id_hash: [u8; 32],
    sign_count: u32,
    auth_flags: u8,
    modality_tag: u8,
    added_block: u64,
    prf_wrap_len: u8,
    prf_wrapped_e2ee: [u8; PRF_WRAPPED_E2EE_LEN],
    label_len: u8,
    label: [u8; MAX_DEV_LABEL_LEN],
}

fn passkey_slot_key(idx: usize) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"id:pk:sl:")
        .push_u64_be(idx as u64)
}

impl PasskeySlotRec {
    fn save(&self, idx: usize) {
        let ll = (self.label_len as usize).min(MAX_DEV_LABEL_LEN);
        let mut b = [0u8; MAX_PK_SLOT_BYTES];
        b[0] = self.status;
        b[1] = self.pk_len;
        b[2..67].copy_from_slice(&self.pk_bytes);
        b[67..99].copy_from_slice(&self.cred_id_hash);
        b[99..131].copy_from_slice(&self.rp_id_hash);
        b[131..135].copy_from_slice(&self.sign_count.to_be_bytes());
        b[135] = self.auth_flags;
        b[136] = self.modality_tag;
        b[137..145].copy_from_slice(&self.added_block.to_be_bytes());
        b[145] = self.prf_wrap_len;
        b[146..206].copy_from_slice(&self.prf_wrapped_e2ee);
        b[206] = ll as u8;
        b[207..207 + ll].copy_from_slice(&self.label[..ll]);
        let k = passkey_slot_key(idx);
        storage::set(k.as_slice(), &b[..207 + ll]);
    }

    fn load(idx: usize) -> Option<Self> {
        if idx >= MAX_PASSKEY_SLOTS {
            return None;
        }
        let k = passkey_slot_key(idx);
        let mut b = [0u8; MAX_PK_SLOT_BYTES];
        let n = storage::get_into(k.as_slice(), &mut b)?;
        if n < FIXED_PK_SLOT_HDR {
            return None;
        }
        let ll = (b[206] as usize)
            .min(MAX_DEV_LABEL_LEN)
            .min(n.saturating_sub(FIXED_PK_SLOT_HDR));
        let mut pk_bytes = [0u8; 65];
        pk_bytes.copy_from_slice(&b[2..67]);
        let mut cred_id_hash = [0u8; 32];
        cred_id_hash.copy_from_slice(&b[67..99]);
        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&b[99..131]);
        let sign_count = u32::from_be_bytes([b[131], b[132], b[133], b[134]]);
        let added_block = u64::from_be_bytes([
            b[137], b[138], b[139], b[140], b[141], b[142], b[143], b[144],
        ]);
        let mut prf_wrapped_e2ee = [0u8; PRF_WRAPPED_E2EE_LEN];
        prf_wrapped_e2ee.copy_from_slice(&b[146..206]);
        let mut label = [0u8; MAX_DEV_LABEL_LEN];
        label[..ll].copy_from_slice(&b[207..207 + ll]);
        Some(Self {
            status: b[0],
            pk_len: b[1],
            pk_bytes,
            cred_id_hash,
            rp_id_hash,
            sign_count,
            auth_flags: b[135],
            modality_tag: b[136],
            added_block,
            prf_wrap_len: if b[145] as usize == PRF_WRAPPED_E2EE_LEN {
                PRF_WRAPPED_E2EE_LEN as u8
            } else {
                0
            },
            prf_wrapped_e2ee,
            label_len: ll as u8,
            label,
        })
    }

    fn parse_init_desc(desc: &[u8], now_block: u64) -> Result<Self, i32> {
        if desc.is_empty() {
            return Err(-3);
        }
        let pk_len = desc[0] as usize;
        if pk_len != 33 && pk_len != 64 && pk_len != 65 {
            return Err(-23);
        }
        // Minimum bytes: 1 + pk_len + 32 + 32 + 1 + 1 + 1 + 1
        if desc.len() < 1 + pk_len + 68 {
            return Err(-3);
        }
        let pk_slice = &desc[1..1 + pk_len];
        if pk_slice.iter().all(|&x| x == 0) {
            return Err(-23);
        }
        let mut pk_bytes = [0u8; 65];
        pk_bytes[..pk_len].copy_from_slice(pk_slice);
        let mut pos = 1 + pk_len;
        let mut cred_id_hash = [0u8; 32];
        cred_id_hash.copy_from_slice(&desc[pos..pos + 32]);
        pos += 32;
        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&desc[pos..pos + 32]);
        pos += 32;
        if cred_id_hash == [0u8; 32] || rp_id_hash == [0u8; 32] {
            return Err(-23);
        }
        let auth_flags = desc[pos];
        let modality_tag = desc[pos + 1];
        let ll = desc[pos + 2] as usize;
        pos += 3;
        if modality_tag > 3 || ll > MAX_DEV_LABEL_LEN || pos + ll + 1 > desc.len() {
            return Err(-23);
        }
        let eff_lbl = if ll == 0 {
            b"Passkey".as_slice()
        } else {
            &desc[pos..pos + ll]
        };
        pos += ll;
        let prf_len = desc[pos] as usize;
        pos += 1;
        if (prf_len != 0 && prf_len != PRF_WRAPPED_E2EE_LEN) || pos + prf_len != desc.len() {
            return Err(-23);
        }
        let mut prf_wrapped_e2ee = [0u8; PRF_WRAPPED_E2EE_LEN];
        if prf_len == PRF_WRAPPED_E2EE_LEN {
            prf_wrapped_e2ee.copy_from_slice(&desc[pos..pos + PRF_WRAPPED_E2EE_LEN]);
        }
        let mut label = [0u8; MAX_DEV_LABEL_LEN];
        label[..eff_lbl.len()].copy_from_slice(eff_lbl);
        Ok(Self {
            status: PASSKEY_STATUS_ACTIVE,
            pk_len: pk_len as u8,
            pk_bytes,
            cred_id_hash,
            rp_id_hash,
            sign_count: 0,
            auth_flags,
            modality_tag,
            added_block: now_block,
            prf_wrap_len: prf_len as u8,
            prf_wrapped_e2ee,
            label_len: eff_lbl.len() as u8,
            label,
        })
    }
}

fn count_active_passkeys() -> usize {
    let mut cnt = 0usize;
    let mut i = 0usize;
    while i < MAX_PASSKEY_SLOTS {
        if let Some(s) = PasskeySlotRec::load(i) {
            if s.status == PASSKEY_STATUS_ACTIVE {
                cnt += 1;
            }
        }
        i += 1;
    }
    cnt
}

fn revoke_all_passkeys_internal() {
    let mut i = 0usize;
    while i < MAX_PASSKEY_SLOTS {
        if let Some(mut s) = PasskeySlotRec::load(i) {
            if s.status == PASSKEY_STATUS_ACTIVE {
                s.status = PASSKEY_STATUS_REVOKED;
                s.prf_wrap_len = 0;
                s.prf_wrapped_e2ee = [0u8; PRF_WRAPPED_E2EE_LEN];
                s.save(i);
            }
        }
        i += 1;
    }
}

fn allocate_passkey_slot(new_rec: &PasskeySlotRec) -> Result<usize, i32> {
    let mut free_slot: Option<usize> = None;
    let mut i = 0usize;
    while i < MAX_PASSKEY_SLOTS {
        match PasskeySlotRec::load(i) {
            Some(existing) if existing.status == PASSKEY_STATUS_ACTIVE => {
                let n = existing.pk_len as usize;
                let m = new_rec.pk_len as usize;
                if existing.cred_id_hash == new_rec.cred_id_hash
                    || (n == m && existing.pk_bytes[..n] == new_rec.pk_bytes[..m])
                {
                    return Err(-34); // Duplicate Passkey credential or public key
                }
            }
            _ => {
                if free_slot.is_none() {
                    free_slot = Some(i);
                }
            }
        }
        i += 1;
    }
    let idx = free_slot.ok_or(-32)?;
    new_rec.save(idx);
    Ok(idx)
}

fn u64_topic_id(v: u64) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[24..32].copy_from_slice(&v.to_be_bytes());
    t
}

fn base64url_encode_32(input: &[u8; 32], out: &mut [u8; 43]) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut i = 0usize;
    let mut o = 0usize;
    while i + 3 <= 30 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out[o] = ALPHABET[((n >> 18) & 0x3F) as usize];
        out[o + 1] = ALPHABET[((n >> 12) & 0x3F) as usize];
        out[o + 2] = ALPHABET[((n >> 6) & 0x3F) as usize];
        out[o + 3] = ALPHABET[(n & 0x3F) as usize];
        i += 3;
        o += 4;
    }
    let n = ((input[30] as u32) << 16) | ((input[31] as u32) << 8);
    out[40] = ALPHABET[((n >> 18) & 0x3F) as usize];
    out[41] = ALPHABET[((n >> 12) & 0x3F) as usize];
    out[42] = ALPHABET[((n >> 6) & 0x3F) as usize];
}

fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Exact structural JSON string field matcher (`"<key>" : "<expected_val>"`) preventing
/// substring/suffix smuggling without allocating or pulling in a full JSON parser.
fn json_has_exact_str_field(json: &[u8], quoted_key: &[u8], expected_val: &[u8]) -> bool {
    let min_need = quoted_key.len() + 3 + expected_val.len();
    if json.len() < min_need {
        return false;
    }
    let mut i = 0usize;
    while i + min_need <= json.len() {
        if &json[i..i + quoted_key.len()] == quoted_key {
            let mut p = i + quoted_key.len();
            while p < json.len() && is_json_ws(json[p]) {
                p += 1;
            }
            if p < json.len() && json[p] == b':' {
                p += 1;
                while p < json.len() && is_json_ws(json[p]) {
                    p += 1;
                }
                if p + 1 + expected_val.len() < json.len()
                    && json[p] == b'"'
                    && &json[p + 1..p + 1 + expected_val.len()] == expected_val
                    && json[p + 1 + expected_val.len()] == b'"'
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn json_has_true_bool_field(json: &[u8], quoted_key: &[u8]) -> bool {
    let min_need = quoted_key.len() + 5;
    if json.len() < min_need {
        return false;
    }
    let mut i = 0usize;
    while i + min_need <= json.len() {
        if &json[i..i + quoted_key.len()] == quoted_key {
            let mut p = i + quoted_key.len();
            while p < json.len() && is_json_ws(json[p]) {
                p += 1;
            }
            if p < json.len() && json[p] == b':' {
                p += 1;
                while p < json.len() && is_json_ws(json[p]) {
                    p += 1;
                }
                if p + 4 <= json.len() && &json[p..p + 4] == b"true" {
                    let next_ok = p + 4 == json.len()
                        || matches!(json[p + 4], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n');
                    if next_ok {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Strict W3C WebAuthn Level 2/3 assertion verifier (`0` state writes — safe inside `STATICCALL`):
/// 1. `authData.len() in 37..=256`, `clientDataJson.len() in 48..=1024`, `sigRaw.len() == 64`.
/// 2. `authData[0..32] == slot.rp_id_hash` (strict Relying Party domain binding).
/// 3. `(authData[32] & 0x05) == 0x05` (both `UP = 0x01` and hardware `UV = 0x04` required!).
/// 4. `signCount` clone detection whenever `slot.sign_count > 0 || new_sign_count > 0`.
/// 5. `clientDataJSON` outer `{...}`, exact `"type":"webauthn.get"`, exact 43-char `"challenge"`,
///    and rejects `"crossOrigin":true`.
/// 6. Hardware `NIST P-256` ECDSA SHA-256 verification over `authData || sha256(clientDataJSON)`.
fn verify_webauthn_slot_core(
    slot: &PasskeySlotRec,
    expected_challenge32: &[u8; 32],
    auth_data: &[u8],
    client_data_json: &[u8],
    sig_raw: &[u8],
) -> Result<u32, i32> {
    if slot.status != PASSKEY_STATUS_ACTIVE {
        return Err(-41);
    }
    let pk_len = slot.pk_len as usize;
    if (pk_len != 33 && pk_len != 64 && pk_len != 65)
        || sig_raw.len() != 64
        || auth_data.len() < 37
        || auth_data.len() > 256
        || client_data_json.len() < 48
        || client_data_json.len() > 1024
    {
        return Err(-42);
    }
    if auth_data[0..32] != slot.rp_id_hash {
        return Err(-42);
    }
    // Require both User Present (`0x01`) AND User Verified (`0x04`)
    if (auth_data[32] & 0x05) != 0x05 {
        return Err(-42);
    }
    let new_sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if (slot.sign_count > 0 || new_sign_count > 0) && new_sign_count <= slot.sign_count {
        return Err(-42);
    }

    // Trim surrounding ASCII whitespace on `clientDataJSON` and enforce `{ ... }` object framing
    let mut s = 0usize;
    let mut e = client_data_json.len();
    while s < e && is_json_ws(client_data_json[s]) {
        s += 1;
    }
    while e > s && is_json_ws(client_data_json[e - 1]) {
        e -= 1;
    }
    let trimmed = &client_data_json[s..e];
    if trimmed.len() < 48 || trimmed[0] != b'{' || trimmed[trimmed.len() - 1] != b'}' {
        return Err(-42);
    }
    if !json_has_exact_str_field(trimmed, b"\"type\"", b"webauthn.get") {
        return Err(-42);
    }
    if json_has_true_bool_field(trimmed, b"\"crossOrigin\"") {
        return Err(-42);
    }
    let mut b64_chal = [0u8; 43];
    base64url_encode_32(expected_challenge32, &mut b64_chal);
    if !json_has_exact_str_field(trimmed, b"\"challenge\"", &b64_chal) {
        return Err(-42);
    }

    let client_hash = hps_sdk::crypto::sha256(client_data_json);
    let mut signed_msg = [0u8; 256 + 32];
    signed_msg[..auth_data.len()].copy_from_slice(auth_data);
    signed_msg[auth_data.len()..auth_data.len() + 32].copy_from_slice(&client_hash);

    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(sig_raw);
    if !hps_sdk::crypto::verify_p256_sha256(
        &slot.pk_bytes[..pk_len],
        &signed_msg[..auth_data.len() + 32],
        &sig64,
    ) {
        return Err(-42);
    }
    Ok(new_sign_count)
}

/// Verify against a specific slot (`slot_idx < 4`) or auto-match across active slots (`slot_idx == u64::MAX`),
/// committing monotonic `signCount` progression when `commit_sign_count == true`.
fn verify_passkey_and_maybe_commit(
    slot_idx: u64,
    expected_challenge32: &[u8; 32],
    auth_data: &[u8],
    client_data_json: &[u8],
    sig_raw: &[u8],
    commit_sign_count: bool,
) -> Result<usize, i32> {
    if slot_idx < MAX_PASSKEY_SLOTS as u64 {
        let idx = slot_idx as usize;
        let mut slot = PasskeySlotRec::load(idx).ok_or(-41)?;
        let next_sc = verify_webauthn_slot_core(
            &slot,
            expected_challenge32,
            auth_data,
            client_data_json,
            sig_raw,
        )?;
        if commit_sign_count && next_sc > slot.sign_count {
            slot.sign_count = next_sc;
            slot.save(idx);
        }
        return Ok(idx);
    }
    if slot_idx == u64::MAX || slot_idx == 0xFF {
        let mut any_active = false;
        let mut i = 0usize;
        while i < MAX_PASSKEY_SLOTS {
            if let Some(mut slot) = PasskeySlotRec::load(i) {
                if slot.status == PASSKEY_STATUS_ACTIVE {
                    any_active = true;
                    if let Ok(next_sc) = verify_webauthn_slot_core(
                        &slot,
                        expected_challenge32,
                        auth_data,
                        client_data_json,
                        sig_raw,
                    ) {
                        if commit_sign_count && next_sc > slot.sign_count {
                            slot.sign_count = next_sc;
                            slot.save(i);
                        }
                        return Ok(i);
                    }
                }
            }
            i += 1;
        }
        return Err(if any_active { -42 } else { -41 });
    }
    Err(-23)
}

/// Zero-storage-write pairing announcement signed by the one-time QR `pairEoa` (`msg_sender()`).
/// Immune to `-106` storage-cap griefing while delivering `(passkeyDesc, ek1600)` to Device 1 via logs.
fn handle_announce_passkey_pairing(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let passkey_desc = args.dynamic_bytes(0).ok_or(-3)?;
    let ek_1600 = args.dynamic_bytes(1).ok_or(-3)?;
    if (ek_1600.len() != HYBRID_KEM_EK_LEN && ek_1600.len() != HYBRID_KEM_EK_LEN + 20)
        || passkey_desc.len() > 256
    {
        return Err(-23);
    }
    let parsed = PasskeySlotRec::parse_init_desc(passkey_desc, context::block_number())?;
    let pair_eoa = context::msg_sender();

    let mut payload = [0u8; 2 + 256 + HYBRID_KEM_EK_LEN + 20];
    let dl = passkey_desc.len();
    let ekl = ek_1600.len();
    payload[0..2].copy_from_slice(&(dl as u16).to_be_bytes());
    payload[2..2 + dl].copy_from_slice(passkey_desc);
    payload[2 + dl..2 + dl + ekl].copy_from_slice(ek_1600);
    events::emit(
        &[
            PASSKEY_PAIR_ANNOUNCED,
            addr_topic(&pair_eoa),
            parsed.cred_id_hash,
        ],
        &payload[..2 + dl + ekl],
    );
    ret::write_bool(true);
    Ok(())
}

/// Seal or refresh a slot's `60`-byte `AES-256-GCM(HKDF(PRF), masterSeed32)` E2EE backup in 1 scan.
/// Challenge binds `msg_sender()` (not `prf_wrapped60`), allowing the browser to evaluate `PRF` and
/// produce `sig64` inside the SAME `navigator.credentials.get()` call while `msg_sender()` signs `prf_wrapped60`.
fn handle_seal_passkey_prf_backup(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let slot_idx = args.u64(0).ok_or(-3)? as usize;
    let prf_wrapped60 = args.dynamic_bytes(1).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(2).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(3).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(4).ok_or(-3)?;

    if slot_idx >= MAX_PASSKEY_SLOTS
        || prf_wrapped60.len() != PRF_WRAPPED_E2EE_LEN
        || prf_wrapped60.iter().all(|&x| x == 0)
    {
        return Err(-23);
    }

    let caller = context::msg_sender();
    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    let mut pre = [0u8; 18 + 16 + 20 + 8 + 8 + 20];
    pre[0..18].copy_from_slice(b"SLX_PASSKEY_SEAL_1");
    pre[18..34].copy_from_slice(&context::chain_id());
    pre[34..54].copy_from_slice(&context::self_address());
    pre[54..62].copy_from_slice(&pk_nonce.to_be_bytes());
    pre[62..70].copy_from_slice(&(slot_idx as u64).to_be_bytes());
    pre[70..90].copy_from_slice(&caller);
    let chal32 = hps_sdk::crypto::sha256(&pre);

    verify_passkey_and_maybe_commit(
        slot_idx as u64,
        &chal32,
        auth_data,
        client_data_json,
        sig_raw,
        true,
    )?;
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));

    let mut slot = PasskeySlotRec::load(slot_idx).ok_or(-41)?;
    slot.prf_wrap_len = PRF_WRAPPED_E2EE_LEN as u8;
    slot.prf_wrapped_e2ee.copy_from_slice(prf_wrapped60);
    slot.save(slot_idx);

    events::emit(
        &[
            PASSKEY_PRF_SEALED,
            u64_topic_id(slot_idx as u64),
            addr_topic(&caller),
        ],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

/// Wiped-browser 1-scan Discoverable Passkey login: authorizes `session_delegate` without needing
/// `identityAddr` or `passkeyNonce` prior to `navigator.credentials.get()` returning `userHandle`.
/// Protected by `chainId` + `120`-block TTL + 4-entry rolling signature digest ring.
fn handle_authorize_session_with_passkey(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let slot_idx = args.u64(0).ok_or(-3)?;
    let session_delegate = args.address(1).ok_or(-3)?;
    let allowed = args.bool(2).ok_or(-3)?;
    let expiry_block = args.u64(3).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(4).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(5).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(6).ok_or(-3)?;

    let self_addr = context::self_address();
    let now = context::block_number();
    if session_delegate == [0u8; 20]
        || session_delegate == self_addr
        || now > expiry_block
        || expiry_block > now.saturating_add(120)
    {
        return Err(-23);
    }

    let mut pre = [0u8; 19 + 16 + 20 + 1 + 8];
    pre[0..19].copy_from_slice(b"SLX_PASSKEY_LOGIN_1");
    pre[19..35].copy_from_slice(&context::chain_id());
    pre[35..55].copy_from_slice(&session_delegate);
    pre[55] = u8::from(allowed);
    pre[56..64].copy_from_slice(&expiry_block.to_be_bytes());
    let chal32 = hps_sdk::crypto::sha256(&pre);

    // Anti-replay ring (`[cursor:1B][4 x 32B sig_hash]` = `129B` single storage slot)
    let sig_digest = hps_sdk::crypto::keccak256_host(sig_raw);
    let mut ring = [0u8; 129];
    let _ = storage::get_into(KEY_PASSKEY_REPLAY_RING, &mut ring);
    let mut r = 0usize;
    while r < 4 {
        if ring[1 + r * 32..1 + (r + 1) * 32] == sig_digest {
            return Err(-42);
        }
        r += 1;
    }

    let matched = verify_passkey_and_maybe_commit(
        slot_idx,
        &chal32,
        auth_data,
        client_data_json,
        sig_raw,
        true,
    )?;

    let cur = (ring[0] as usize) & 3;
    ring[1 + cur * 32..1 + (cur + 1) * 32].copy_from_slice(&sig_digest);
    ring[0] = ((cur + 1) & 3) as u8;
    storage::set(KEY_PASSKEY_REPLAY_RING, &ring);

    let dk = delegate_key(&session_delegate);
    storage::set_u64(dk.as_slice(), if allowed { 1 } else { 0 });
    events::emit(
        &[DELEGATE_UPDATED, addr_topic(&session_delegate)],
        &[u8::from(allowed), matched as u8],
    );
    ret::write_u64_word(matched as u64);
    Ok(())
}

/// Cosmetic-only update of `modality_tag` (`0=Biometric, 1=FaceID, 2=Fingerprint, 3=HardwareKey`)
/// and display `label` (`<= 32B`). Cryptographic keys, `rpIdHash`, and `auth_flags` (`BE`) are immutable.
fn handle_update_passkey_metadata(args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let slot_idx = args.u64(0).ok_or(-3)? as usize;
    let modality_tag = args.u64(1).ok_or(-3)?;
    let new_label = args.dynamic_bytes(2).ok_or(-3)?;
    if slot_idx >= MAX_PASSKEY_SLOTS || modality_tag > 3 || new_label.is_empty() || new_label.len() > MAX_DEV_LABEL_LEN {
        return Err(-23);
    }
    let mut slot = PasskeySlotRec::load(slot_idx).ok_or(-23)?;
    if slot.status != PASSKEY_STATUS_ACTIVE {
        return Err(-23);
    }
    slot.modality_tag = modality_tag as u8;
    slot.label = [0u8; MAX_DEV_LABEL_LEN];
    slot.label[..new_label.len()].copy_from_slice(new_label);
    slot.label_len = new_label.len() as u8;
    slot.save(slot_idx);
    events::emit(
        &[
            PASSKEY_METADATA_UPDATED,
            u64_topic_id(slot_idx as u64),
            u64_topic_id(modality_tag),
        ],
        new_label,
    );
    ret::write_bool(true);
    Ok(())
}

fn execute_with_passkey_common(
    slot_idx: u64,
    target: [u8; 20],
    sub_cd: &[u8],
    auth_data: &[u8],
    client_data_json: &[u8],
    sig_raw: &[u8],
) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if !is_identity_active() {
        return Err(ERR_IDENTITY_PENDING_TAKEOVER);
    }
    if get_person_type_internal() != PERSON_TYPE_NATURAL {
        return Err(ERR_NOT_NATURAL_PERSON);
    }
    if target == [0u8; 20] || sub_cd.len() < 4 {
        return Err(-3);
    }
    let self_addr = context::self_address();
    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    let cd_hash = hps_sdk::crypto::keccak256_host(sub_cd);
    let mut challenge_pre = [0u8; 18 + 16 + 20 + 8 + 20 + 32];
    challenge_pre[0..18].copy_from_slice(b"SLX_PASSKEY_EXEC_1");
    challenge_pre[18..34].copy_from_slice(&context::chain_id());
    challenge_pre[34..54].copy_from_slice(&self_addr);
    challenge_pre[54..62].copy_from_slice(&pk_nonce.to_be_bytes());
    challenge_pre[62..82].copy_from_slice(&target);
    challenge_pre[82..114].copy_from_slice(&cd_hash);
    let challenge32 = hps_sdk::crypto::sha256(&challenge_pre);

    verify_passkey_and_maybe_commit(
        slot_idx,
        &challenge32,
        auth_data,
        client_data_json,
        sig_raw,
        true,
    )?;
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));

    let is_self = target == self_addr;
    if !is_self {
        guard_and_promote_outbound_hfs(&target)?;
    }
    let sel = [sub_cd[0], sub_cd[1], sub_cd[2], sub_cd[3]];
    if !is_self
        && (sel == const { selector("approve()") }
            || sel == const { selector("approveAndFinalize()") }
            || sel == const { selector("placeBuyOrder(uint64,uint64)") }
            || sel == const { selector("placeSellOrder(uint64,uint64)") })
    {
        stamp_auth_approval(&target);
    }

    if is_self {
        storage::set_u64(KEY_PASSKEY_ADMIN_ACTIVE, 1);
    }
    let call_res = call::call_raw(&target, sub_cd);
    if is_self {
        storage::set_u64(KEY_PASSKEY_ADMIN_ACTIVE, 0);
    }
    let out = call_res?;
    ret::write(out);
    if !is_self {
        promote_pending_hfs_if_any(&target);
    }
    events::emit(&[EXECUTED_CALL, addr_topic(&target)], &sel);
    Ok(())
}

fn handle_execute_with_passkey(args: &CalldataReader) -> Result<(), i32> {
    let target = args.address(0).ok_or(-3)?;
    let sub_cd = args.dynamic_bytes(1).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(2).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(3).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(4).ok_or(-3)?;
    execute_with_passkey_common(
        u64::MAX,
        target,
        sub_cd,
        auth_data,
        client_data_json,
        sig_raw,
    )
}

fn handle_execute_with_passkey_slot(args: &CalldataReader) -> Result<(), i32> {
    let slot_idx = args.u64(0).ok_or(-3)?;
    let target = args.address(1).ok_or(-3)?;
    let sub_cd = args.dynamic_bytes(2).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(3).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(4).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(5).ok_or(-3)?;
    execute_with_passkey_common(
        slot_idx,
        target,
        sub_cd,
        auth_data,
        client_data_json,
        sig_raw,
    )
}

fn handle_execute_batch_with_passkey_slot(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if !is_identity_active() {
        return Err(ERR_IDENTITY_PENDING_TAKEOVER);
    }
    let slot_idx = args.u64(0).ok_or(-3)?;
    let packed_calls = args.dynamic_bytes(1).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(2).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(3).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(4).ok_or(-3)?;

    let self_addr = context::self_address();
    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    let cd_hash = hps_sdk::crypto::keccak256_host(packed_calls);
    let mut challenge_pre = [0u8; 114];
    challenge_pre[0..18].copy_from_slice(b"SLX_PASSKEY_EXEC_1");
    challenge_pre[18..34].copy_from_slice(&context::chain_id());
    challenge_pre[34..54].copy_from_slice(&self_addr);
    challenge_pre[54..62].copy_from_slice(&pk_nonce.to_be_bytes());
    // `target = [0u8; 20]` domain-separates `executeBatchWithPasskeySlot` from single-target `executeWithPasskeySlot`
    challenge_pre[82..114].copy_from_slice(&cd_hash);
    let challenge32 = hps_sdk::crypto::sha256(&challenge_pre);

    verify_passkey_and_maybe_commit(
        slot_idx,
        &challenge32,
        auth_data,
        client_data_json,
        sig_raw,
        true,
    )?;
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));
    execute_batch_internal(packed_calls, true, true)
}

/// `STATICCALL`-safe external hardware Passkey step-up verifier (used by `AccountingLedger` CFO
/// circuit-breaker unlock and high-assurance external subroutines). Performs zero storage writes.
fn handle_verify_passkey_assertion(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        ret::write_bool(false);
        return Ok(());
    }
    let slot_idx = args.u64(0).ok_or(-3)?;
    let expected_challenge32 = args.bytes32(1).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(2).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(3).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(4).ok_or(-3)?;

    let ok = verify_passkey_and_maybe_commit(
        slot_idx,
        &expected_challenge32,
        auth_data,
        client_data_json,
        sig_raw,
        false,
    )
    .is_ok();
    ret::write_bool(ok);
    Ok(())
}

fn handle_active_passkey_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(count_active_passkeys() as u64);
    Ok(())
}

fn handle_passkey_pubkey(_args: &CalldataReader) -> Result<(), i32> {
    let mut i = 0usize;
    while i < MAX_PASSKEY_SLOTS {
        if let Some(s) = PasskeySlotRec::load(i) {
            if s.status == PASSKEY_STATUS_ACTIVE {
                let n = s.pk_len as usize;
                if n == 33 || n == 64 || n == 65 {
                    ret::write_abi_bytes(&s.pk_bytes[..n]);
                    return Ok(());
                }
            }
        }
        i += 1;
    }
    ret::write_abi_bytes(&[]);
    Ok(())
}

fn handle_passkey_nonce(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_PASSKEY_NONCE));
    Ok(())
}

fn handle_get_passkeys(_args: &CalldataReader) -> Result<(), i32> {
    unsafe {
        let out = &mut *core::ptr::addr_of_mut!(ID_VIEW_OUT);
        let mut pos = 2usize;
        let mut written = 0u16;
        let mut i = 0usize;
        while i < MAX_PASSKEY_SLOTS {
            if let Some(s) = PasskeySlotRec::load(i) {
                if s.status != PASSKEY_STATUS_EMPTY {
                    let ll = s.label_len as usize;
                    let need = 1 + FIXED_PK_SLOT_HDR + ll;
                    if pos + need > out.len() {
                        break;
                    }
                    out[pos] = i as u8;
                    out[pos + 1] = s.status;
                    out[pos + 2] = s.pk_len;
                    out[pos + 3..pos + 68].copy_from_slice(&s.pk_bytes);
                    out[pos + 68..pos + 100].copy_from_slice(&s.cred_id_hash);
                    out[pos + 100..pos + 132].copy_from_slice(&s.rp_id_hash);
                    out[pos + 132..pos + 136].copy_from_slice(&s.sign_count.to_be_bytes());
                    out[pos + 136] = s.auth_flags;
                    out[pos + 137] = s.modality_tag;
                    out[pos + 138..pos + 146].copy_from_slice(&s.added_block.to_be_bytes());
                    out[pos + 146] = s.prf_wrap_len;
                    out[pos + 147..pos + 207].copy_from_slice(&s.prf_wrapped_e2ee);
                    out[pos + 207] = ll as u8;
                    pos += 208;
                    out[pos..pos + ll].copy_from_slice(&s.label[..ll]);
                    pos += ll;
                    written += 1;
                }
            }
            i += 1;
        }
        out[0..2].copy_from_slice(&written.to_be_bytes());
        ret::write(&out[..pos]);
    }
    Ok(())
}

// ============================================================================
// Option A Dual-Key Custody (`2-of-{Passkeys, MasterKey}`) & Timelocked `1-Key` Master Recovery (`v8`)
// ============================================================================

const FIXED_MASTER_EMERG_HDR: usize = 1 + 8 + 8 + 8 + 20 + 2; // 47B
const MAX_MASTER_EMERG_LEN: usize = FIXED_MASTER_EMERG_HDR + 256;

struct MasterEmergRec {
    status: u8,
    session_id: u64,
    initiated_block: u64,
    unlock_block: u64,
    new_delegate: [u8; 20],
    desc_len: u16,
    new_desc: [u8; 256],
}

impl MasterEmergRec {
    fn save(&self) {
        let dl = (self.desc_len as usize).min(256);
        let mut b = [0u8; MAX_MASTER_EMERG_LEN];
        b[0] = self.status;
        b[1..9].copy_from_slice(&self.session_id.to_be_bytes());
        b[9..17].copy_from_slice(&self.initiated_block.to_be_bytes());
        b[17..25].copy_from_slice(&self.unlock_block.to_be_bytes());
        b[25..45].copy_from_slice(&self.new_delegate);
        b[45..47].copy_from_slice(&(dl as u16).to_be_bytes());
        b[47..47 + dl].copy_from_slice(&self.new_desc[..dl]);
        storage::set(KEY_MASTER_EMERG, &b[..47 + dl]);
    }

    fn load() -> Option<Self> {
        let mut b = [0u8; MAX_MASTER_EMERG_LEN];
        let n = storage::get_into(KEY_MASTER_EMERG, &mut b)?;
        if n < FIXED_MASTER_EMERG_HDR {
            return None;
        }
        let dl = (u16::from_be_bytes([b[45], b[46]]) as usize)
            .min(256)
            .min(n.saturating_sub(FIXED_MASTER_EMERG_HDR));
        let mut new_delegate = [0u8; 20];
        new_delegate.copy_from_slice(&b[25..45]);
        let mut new_desc = [0u8; 256];
        new_desc[..dl].copy_from_slice(&b[47..47 + dl]);
        Some(Self {
            status: b[0],
            session_id: u64::from_be_bytes([b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8]]),
            initiated_block: u64::from_be_bytes([
                b[9], b[10], b[11], b[12], b[13], b[14], b[15], b[16],
            ]),
            unlock_block: u64::from_be_bytes([
                b[17], b[18], b[19], b[20], b[21], b[22], b[23], b[24],
            ]),
            new_delegate,
            desc_len: dl as u16,
            new_desc,
        })
    }
}

fn get_master_key_addr() -> [u8; 20] {
    storage::get_address(KEY_MASTER_ADDR).unwrap_or([0u8; 20])
}

fn store_master_key_and_wrap(master_addr: &[u8; 20], master_wrapped60: &[u8]) -> Result<(), i32> {
    let self_addr = context::self_address();
    if *master_addr == [0u8; 20] || *master_addr == self_addr {
        return Err(-23);
    }
    if !master_wrapped60.is_empty() && master_wrapped60.len() != PRF_WRAPPED_E2EE_LEN {
        return Err(-23);
    }
    let prev = get_master_key_addr();
    storage::set_address(KEY_MASTER_ADDR, master_addr);
    storage::set(KEY_MASTER_WRAPPED_E2EE, master_wrapped60);
    events::emit(
        &[MASTER_KEY_UPDATED, addr_topic(&prev), addr_topic(master_addr)],
        master_wrapped60,
    );
    Ok(())
}

fn cancel_pending_master_emerg_if_any() {
    if let Some(mut rec) = MasterEmergRec::load() {
        if rec.status == MASTER_EMERG_TIMELOCKED {
            rec.status = MASTER_EMERG_CANCELLED;
            rec.save();
        }
    }
}

fn verify_dual_passkey_or_master(
    slot1: u64,
    chal32: &[u8; 32],
    auth_data1: &[u8],
    client_data_json1: &[u8],
    sig1: &[u8],
    second_factor: &[u8],
) -> Result<usize, i32> {
    if second_factor.is_empty() {
        return Err(ERR_DUAL_AUTH_REQUIRED);
    }
    let slot1_resolved = verify_passkey_and_maybe_commit(
        slot1,
        chal32,
        auth_data1,
        client_data_json1,
        sig1,
        true,
    )?;

    match second_factor[0] {
        SECOND_FACTOR_MASTER_KEY => {
            if second_factor.len() != 66 {
                return Err(-23);
            }
            let master_addr = get_master_key_addr();
            if master_addr == [0u8; 20] {
                return Err(ERR_DUAL_AUTH_REQUIRED);
            }
            let mut sig65 = [0u8; 65];
            sig65.copy_from_slice(&second_factor[1..66]);
            if !hps_sdk::crypto::verify_secp256k1_eoa(&master_addr, chal32, &sig65) {
                return Err(-42);
            }
            Ok(slot1_resolved)
        }
        SECOND_FACTOR_PASSKEY => {
            if second_factor.len() < 1 + 1 + 2 + 37 + 2 + 48 + 64 {
                return Err(-23);
            }
            let slot2_raw = second_factor[1];
            let slot2_u64 = if slot2_raw == 0xFF {
                u64::MAX
            } else {
                slot2_raw as u64
            };
            let ad2_len = u16::from_be_bytes([second_factor[2], second_factor[3]]) as usize;
            if 4 + ad2_len + 2 + 64 > second_factor.len() {
                return Err(-23);
            }
            let ad2 = &second_factor[4..4 + ad2_len];
            let cd_off = 4 + ad2_len;
            let cd2_len =
                u16::from_be_bytes([second_factor[cd_off], second_factor[cd_off + 1]]) as usize;
            if cd_off + 2 + cd2_len + 64 != second_factor.len() {
                return Err(-23);
            }
            let cd2 = &second_factor[cd_off + 2..cd_off + 2 + cd2_len];
            let sig2 = &second_factor[cd_off + 2 + cd2_len..];

            if slot2_u64 < MAX_PASSKEY_SLOTS as u64 && (slot2_u64 as usize) == slot1_resolved {
                return Err(ERR_DUAL_AUTH_REQUIRED);
            }
            let slot2_resolved =
                verify_passkey_and_maybe_commit(slot2_u64, chal32, ad2, cd2, sig2, true)?;
            if slot2_resolved == slot1_resolved {
                return Err(ERR_DUAL_AUTH_REQUIRED);
            }
            Ok(slot1_resolved)
        }
        _ => Err(-23),
    }
}

fn handle_initialize_with_passkey_and_master(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-22);
    }
    let session_delegate = args.address(0).ok_or(-3)?;
    let handle_str = args.dynamic_bytes(1).ok_or(-3)?;
    let nick_str = args.dynamic_bytes(2).ok_or(-3)?;
    let secp_pub64 = args.dynamic_bytes(3).ok_or(-3)?;
    let ed_pub32 = args.bytes32(4).ok_or(-3)?;
    let full_name = args.dynamic_bytes(5).ok_or(-3)?;
    let billing_addr = args.dynamic_bytes(6).ok_or(-3)?;
    let shipping_addr = args.dynamic_bytes(7).ok_or(-3)?;
    let passkey_desc = args.dynamic_bytes(8).ok_or(-3)?;
    let master_addr = args.address(9).ok_or(-3)?;
    let master_wrapped60 = args.dynamic_bytes(10).ok_or(-3)?;

    if handle_str.is_empty()
        || handle_str.len() > 64
        || nick_str.is_empty()
        || nick_str.len() > 32
    {
        return Err(-23);
    }
    let self_addr = context::self_address();
    if session_delegate == self_addr || master_addr == [0u8; 20] || master_addr == self_addr {
        return Err(-23);
    }
    if !master_wrapped60.is_empty() && master_wrapped60.len() != PRF_WRAPPED_E2EE_LEN {
        return Err(-23);
    }

    let slot0 = PasskeySlotRec::parse_init_desc(passkey_desc, context::block_number())?;
    store_validated_encryption_keys(&self_addr, secp_pub64, &ed_pub32)?;
    if !full_name.is_empty() || !billing_addr.is_empty() || !shipping_addr.is_empty() {
        store_contact_fields_internal(&self_addr, full_name, billing_addr, shipping_addr)?;
    }

    storage::set_address(KEY_OWNER, &self_addr);
    storage::set(KEY_HANDLE, handle_str);
    storage::set(KEY_NICKNAME, nick_str);
    storage::set_u64(KEY_INIT, 1);
    slot0.save(0);
    store_master_key_and_wrap(&master_addr, master_wrapped60)?;

    if session_delegate != [0u8; 20] {
        let dk = delegate_key(&session_delegate);
        storage::set_u64(dk.as_slice(), 1);
        events::emit(&[DELEGATE_UPDATED, addr_topic(&session_delegate)], &[1u8]);
    }

    events::emit(&[IDENTITY_INITIALIZED, addr_topic(&self_addr)], handle_str);
    events::emit(&[NICKNAME_UPDATED, addr_topic(&self_addr)], nick_str);
    events::emit(
        &[
            PASSKEY_ADDED,
            u64_topic_id(0),
            slot0.cred_id_hash,
            addr_topic(&session_delegate),
        ],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

/// Single-transaction Natural-Person Persona initializer + post-quantum `ML-KEM-1024` key setup +
/// optional Passkey/Master custody lock + synchronous HFS-to-HFS `IdentityRegistry` &
/// `SandboxFaucet` registration:
/// - Collapses the legacy 6-tx Persona onboarding sequence into a single atomic HFS execution
///   after contract instantiation (`CREATE Identity` [+ optional `CREATE Authorization`]).
/// - Stores `secp_pub64`, `ed_pub32`, AND `hybrid_kem_ek` (`1,600B`) atomically before locking
///   `KEY_OWNER = self_addr` for Passkey custody (eliminating the `ERR_PASSKEY_CUSTODY_LOCKED`
///   revert on `setHybridKemKey`).
/// - Performs direct HFS-to-HFS `selfRegisterIdentity(reservation_sig)` on `unique_id_reg` (when
///   non-zero) and `sealIdentity(self_addr, seal_auth_obj)` on `sandbox_faucet` (when both
///   `sandbox_faucet` and `seal_auth_obj` are non-zero), so any nickname or registry rejection
///   atomically rolls back the entire initialization.
fn handle_initialize_full_and_register(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-22);
    }
    let owner_or_delegate = args.address(0).ok_or(-3)?;
    let handle_str = args.dynamic_bytes(1).ok_or(-3)?;
    let nick_str = args.dynamic_bytes(2).ok_or(-3)?;
    let secp_pub64 = args.dynamic_bytes(3).ok_or(-3)?;
    let ed_pub32 = args.bytes32(4).ok_or(-3)?;
    let hybrid_kem_ek = args.dynamic_bytes(5).ok_or(-3)?;
    let full_name = args.dynamic_bytes(6).ok_or(-3)?;
    let billing_addr = args.dynamic_bytes(7).ok_or(-3)?;
    let shipping_addr = args.dynamic_bytes(8).ok_or(-3)?;
    let passkey_desc = args.dynamic_bytes(9).ok_or(-3)?;
    let master_addr = args.address(10).ok_or(-3)?;
    let master_wrapped60 = args.dynamic_bytes(11).ok_or(-3)?;
    let unique_id_reg = args.address(12).ok_or(-3)?;
    let reservation_sig = args.dynamic_bytes(13).ok_or(-3)?;
    let sandbox_faucet = args.address(14).ok_or(-3)?;
    let seal_auth_obj = args.address(15).ok_or(-3)?;

    if handle_str.is_empty()
        || handle_str.len() > 64
        || nick_str.is_empty()
        || nick_str.len() > 32
        || reservation_sig.len() > 65
    {
        return Err(-23);
    }
    if !hybrid_kem_ek.is_empty()
        && (hybrid_kem_ek.len() != HYBRID_KEM_EK_LEN || hybrid_kem_ek.iter().all(|&b| b == 0))
    {
        return Err(-23);
    }
    if !master_wrapped60.is_empty() && master_wrapped60.len() != PRF_WRAPPED_E2EE_LEN {
        return Err(-23);
    }

    let self_addr = context::self_address();
    if owner_or_delegate == self_addr
        || unique_id_reg == self_addr
        || sandbox_faucet == self_addr
        || seal_auth_obj == self_addr
    {
        return Err(-23);
    }
    if passkey_desc.is_empty() {
        if owner_or_delegate == [0u8; 20] || master_addr == self_addr {
            return Err(-23);
        }
    } else if master_addr == [0u8; 20] || master_addr == self_addr {
        return Err(-23);
    }

    let mut res_sig_buf = [0u8; 65];
    let res_sig_len = reservation_sig.len();
    if res_sig_len > 0 {
        res_sig_buf[..res_sig_len].copy_from_slice(reservation_sig);
    }

    let parsed_slot0 = if !passkey_desc.is_empty() {
        Some(PasskeySlotRec::parse_init_desc(passkey_desc, context::block_number())?)
    } else {
        None
    };

    let evt_actor = if parsed_slot0.is_some() {
        &self_addr
    } else {
        &owner_or_delegate
    };
    store_validated_encryption_keys(evt_actor, secp_pub64, &ed_pub32)?;
    if hybrid_kem_ek.len() == HYBRID_KEM_EK_LEN {
        storage::set(KEY_HYBRID_KEM_EK, hybrid_kem_ek);
    }
    if !full_name.is_empty() || !billing_addr.is_empty() || !shipping_addr.is_empty() {
        store_contact_fields_internal(evt_actor, full_name, billing_addr, shipping_addr)?;
    }

    storage::set(KEY_HANDLE, handle_str);
    storage::set(KEY_NICKNAME, nick_str);
    storage::set_u64(KEY_INIT, 1);

    if let Some(slot0) = parsed_slot0 {
        storage::set_address(KEY_OWNER, &self_addr);
        slot0.save(0);
        store_master_key_and_wrap(&master_addr, master_wrapped60)?;
        if owner_or_delegate != [0u8; 20] {
            let dk = delegate_key(&owner_or_delegate);
            storage::set_u64(dk.as_slice(), 1);
            events::emit(&[DELEGATE_UPDATED, addr_topic(&owner_or_delegate)], &[1u8]);
        }
        events::emit(&[IDENTITY_INITIALIZED, addr_topic(&self_addr)], handle_str);
        events::emit(&[NICKNAME_UPDATED, addr_topic(&self_addr)], nick_str);
        events::emit(
            &[
                PASSKEY_ADDED,
                u64_topic_id(0),
                slot0.cred_id_hash,
                addr_topic(&owner_or_delegate),
            ],
            &[],
        );
    } else {
        storage::set_address(KEY_OWNER, &owner_or_delegate);
        if master_addr != [0u8; 20] {
            store_master_key_and_wrap(&master_addr, master_wrapped60)?;
        }
        events::emit(&[IDENTITY_INITIALIZED, addr_topic(&owner_or_delegate)], handle_str);
        events::emit(&[NICKNAME_UPDATED, addr_topic(&owner_or_delegate)], nick_str);
    }

    if unique_id_reg != [0u8; 20] {
        guard_and_promote_outbound_hfs(&unique_id_reg)?;
        let self_reg_cd = CallEncoder::<256>::new(const {
            selector("selfRegisterIdentity(bytes)")
        })
        .push_u64(32)
        .push_dynamic_bytes_tail(&res_sig_buf[..res_sig_len]);
        let _ = call::call_raw(&unique_id_reg, self_reg_cd.as_slice())?;
        promote_pending_hfs_if_any(&unique_id_reg);
        events::emit(
            &[EXECUTED_CALL, addr_topic(&unique_id_reg)],
            &const { selector("selfRegisterIdentity(bytes)") },
        );
    }

    if sandbox_faucet != [0u8; 20] && seal_auth_obj != [0u8; 20] {
        let seal_cd = CallEncoder::<96>::new(const {
            selector("sealIdentity(address,address)")
        })
        .push_address(&self_addr)
        .push_address(&seal_auth_obj);
        let _ = call::call_raw(&sandbox_faucet, seal_cd.as_slice())?;
    }

    ret::write_bool(true);
    Ok(())
}

fn handle_enroll_first_passkey_with_master(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if count_active_passkeys() > 0 {
        return Err(ERR_PASSKEY_CUSTODY_LOCKED);
    }
    let caller = context::msg_sender();
    if !is_legacy_owner_eoa(&caller) {
        return Err(-21);
    }
    let passkey_desc = args.dynamic_bytes(0).ok_or(-3)?;
    let master_addr = args.address(1).ok_or(-3)?;
    let master_wrapped60 = args.dynamic_bytes(2).ok_or(-3)?;

    store_master_key_and_wrap(&master_addr, master_wrapped60)?;
    let slot0 = PasskeySlotRec::parse_init_desc(passkey_desc, context::block_number())?;
    let idx = allocate_passkey_slot(&slot0)?;

    let self_addr = context::self_address();
    storage::set_address(KEY_OWNER, &self_addr);
    if caller != [0u8; 20] && caller != self_addr {
        let dk = delegate_key(&caller);
        storage::set_u64(dk.as_slice(), 1);
        events::emit(&[DELEGATE_UPDATED, addr_topic(&caller)], &[1u8]);
    }
    events::emit(
        &[
            PASSKEY_ADDED,
            u64_topic_id(idx as u64),
            slot0.cred_id_hash,
            addr_topic(&caller),
        ],
        &[],
    );
    ret::write_u64_word(idx as u64);
    Ok(())
}

fn handle_add_passkey_dual(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let slot1 = args.u64(0).ok_or(-3)?;
    let new_desc = args.dynamic_bytes(1).ok_or(-3)?;
    let new_delegate = args.address(2).ok_or(-3)?;
    let sealed_e2ee = args.dynamic_bytes(3).ok_or(-3)?;
    let auth_data1 = args.dynamic_bytes(4).ok_or(-3)?;
    let client_data_json1 = args.dynamic_bytes(5).ok_or(-3)?;
    let sig1 = args.dynamic_bytes(6).ok_or(-3)?;
    let second_factor = args.dynamic_bytes(7).ok_or(-3)?;

    if !sealed_e2ee.is_empty() && sealed_e2ee.len() != HYBRID_SEALED_KEY32_LEN {
        return Err(-23);
    }
    let self_addr = context::self_address();
    if new_delegate == self_addr {
        return Err(-23);
    }
    let new_rec = PasskeySlotRec::parse_init_desc(new_desc, context::block_number())?;

    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    let desc_hash = hps_sdk::crypto::keccak256_host(new_desc);
    let seal_hash = hps_sdk::crypto::keccak256_host(sealed_e2ee);
    let mut pre = [0u8; 17 + 16 + 20 + 8 + 32 + 20 + 32];
    pre[0..17].copy_from_slice(b"SLX_PASSKEY_ADD_2");
    pre[17..33].copy_from_slice(&context::chain_id());
    pre[33..53].copy_from_slice(&self_addr);
    pre[53..61].copy_from_slice(&pk_nonce.to_be_bytes());
    pre[61..93].copy_from_slice(&desc_hash);
    pre[93..113].copy_from_slice(&new_delegate);
    pre[113..145].copy_from_slice(&seal_hash);
    let chal32 = hps_sdk::crypto::sha256(&pre);

    verify_dual_passkey_or_master(
        slot1,
        &chal32,
        auth_data1,
        client_data_json1,
        sig1,
        second_factor,
    )?;
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));
    cancel_pending_master_emerg_if_any();

    let slot_idx = allocate_passkey_slot(&new_rec)?;
    if new_delegate != [0u8; 20] {
        let dk = delegate_key(&new_delegate);
        storage::set_u64(dk.as_slice(), 1);
        events::emit(&[DELEGATE_UPDATED, addr_topic(&new_delegate)], &[1u8]);
    }
    events::emit(
        &[
            PASSKEY_ADDED,
            u64_topic_id(slot_idx as u64),
            new_rec.cred_id_hash,
            addr_topic(&new_delegate),
        ],
        sealed_e2ee,
    );
    ret::write_u64_word(slot_idx as u64);
    Ok(())
}

fn handle_remove_passkey_dual(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let slot1 = args.u64(0).ok_or(-3)?;
    let target_slot = args.u64(1).ok_or(-3)? as usize;
    let revoke_delegate = args.address(2).ok_or(-3)?;
    let new_secp64 = args.dynamic_bytes(3).ok_or(-3)?;
    let new_ed32 = args.bytes32(4).ok_or(-3)?;
    let rewrapped_packed = args.dynamic_bytes(5).ok_or(-3)?;
    let auth_data1 = args.dynamic_bytes(6).ok_or(-3)?;
    let client_data_json1 = args.dynamic_bytes(7).ok_or(-3)?;
    let sig1 = args.dynamic_bytes(8).ok_or(-3)?;
    let second_factor = args.dynamic_bytes(9).ok_or(-3)?;

    if target_slot >= MAX_PASSKEY_SLOTS {
        return Err(-23);
    }
    if count_active_passkeys() <= 1 {
        return Err(-33);
    }
    let mut target_rec = PasskeySlotRec::load(target_slot).ok_or(-23)?;
    if target_rec.status != PASSKEY_STATUS_ACTIVE {
        return Err(-23);
    }

    let self_addr = context::self_address();
    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    let secp_hash = hps_sdk::crypto::keccak256_host(new_secp64);
    let wrap_hash = hps_sdk::crypto::keccak256_host(rewrapped_packed);
    let mut pre = [0u8; 17 + 16 + 20 + 8 + 8 + 20 + 32 + 32 + 32];
    pre[0..17].copy_from_slice(b"SLX_PASSKEY_REM_2");
    pre[17..33].copy_from_slice(&context::chain_id());
    pre[33..53].copy_from_slice(&self_addr);
    pre[53..61].copy_from_slice(&pk_nonce.to_be_bytes());
    pre[61..69].copy_from_slice(&(target_slot as u64).to_be_bytes());
    pre[69..89].copy_from_slice(&revoke_delegate);
    pre[89..121].copy_from_slice(&secp_hash);
    pre[121..153].copy_from_slice(&new_ed32);
    pre[153..185].copy_from_slice(&wrap_hash);
    let chal32 = hps_sdk::crypto::sha256(&pre);

    verify_dual_passkey_or_master(
        slot1,
        &chal32,
        auth_data1,
        client_data_json1,
        sig1,
        second_factor,
    )?;
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));
    cancel_pending_master_emerg_if_any();

    let removed_cred = target_rec.cred_id_hash;
    target_rec.status = PASSKEY_STATUS_REVOKED;
    target_rec.prf_wrap_len = 0;
    target_rec.prf_wrapped_e2ee = [0u8; PRF_WRAPPED_E2EE_LEN];
    target_rec.save(target_slot);

    if revoke_delegate != [0u8; 20] {
        let dk = delegate_key(&revoke_delegate);
        storage::set_u64(dk.as_slice(), 0);
        events::emit(&[DELEGATE_UPDATED, addr_topic(&revoke_delegate)], &[0u8]);
    }

    if !new_secp64.is_empty() {
        store_validated_encryption_keys(&self_addr, new_secp64, &new_ed32)?;
        if !rewrapped_packed.is_empty() {
            let cnt = rewrapped_packed[0] as usize;
            if rewrapped_packed.len() != 1 + cnt * (1 + PRF_WRAPPED_E2EE_LEN)
                || cnt > MAX_PASSKEY_SLOTS
            {
                return Err(-23);
            }
            let mut j = 0usize;
            while j < cnt {
                let off = 1 + j * (1 + PRF_WRAPPED_E2EE_LEN);
                let s_idx = rewrapped_packed[off] as usize;
                if s_idx < MAX_PASSKEY_SLOTS && s_idx != target_slot {
                    if let Some(mut surv) = PasskeySlotRec::load(s_idx) {
                        if surv.status == PASSKEY_STATUS_ACTIVE {
                            surv.prf_wrap_len = PRF_WRAPPED_E2EE_LEN as u8;
                            surv.prf_wrapped_e2ee
                                .copy_from_slice(&rewrapped_packed[off + 1..off + 61]);
                            surv.save(s_idx);
                        }
                    }
                }
                j += 1;
            }
        }
    }

    events::emit(
        &[PASSKEY_REMOVED, u64_topic_id(target_slot as u64), removed_cred],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_rotate_master_key_dual(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let slot1 = args.u64(0).ok_or(-3)?;
    let new_master_addr = args.address(1).ok_or(-3)?;
    let new_master_wrapped60 = args.dynamic_bytes(2).ok_or(-3)?;
    let auth_data1 = args.dynamic_bytes(3).ok_or(-3)?;
    let client_data_json1 = args.dynamic_bytes(4).ok_or(-3)?;
    let sig1 = args.dynamic_bytes(5).ok_or(-3)?;
    let second_factor = args.dynamic_bytes(6).ok_or(-3)?;

    let self_addr = context::self_address();
    if new_master_addr == [0u8; 20] || new_master_addr == self_addr {
        return Err(-23);
    }
    if !new_master_wrapped60.is_empty() && new_master_wrapped60.len() != PRF_WRAPPED_E2EE_LEN {
        return Err(-23);
    }

    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    let wrap_hash = hps_sdk::crypto::keccak256_host(new_master_wrapped60);
    let mut pre = [0u8; 19 + 16 + 20 + 8 + 20 + 32];
    pre[0..19].copy_from_slice(b"SLX_MASTER_ROTATE_2");
    pre[19..35].copy_from_slice(&context::chain_id());
    pre[35..55].copy_from_slice(&self_addr);
    pre[55..63].copy_from_slice(&pk_nonce.to_be_bytes());
    pre[63..83].copy_from_slice(&new_master_addr);
    pre[83..115].copy_from_slice(&wrap_hash);
    let chal32 = hps_sdk::crypto::sha256(&pre);

    verify_dual_passkey_or_master(
        slot1,
        &chal32,
        auth_data1,
        client_data_json1,
        sig1,
        second_factor,
    )?;
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));
    cancel_pending_master_emerg_if_any();
    store_master_key_and_wrap(&new_master_addr, new_master_wrapped60)?;
    ret::write_bool(true);
    Ok(())
}

fn handle_initiate_master_emergency_recovery(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let master_addr = get_master_key_addr();
    if master_addr == [0u8; 20] {
        return Err(-38);
    }
    let new_desc = args.dynamic_bytes(0).ok_or(-3)?;
    let new_delegate = args.address(1).ok_or(-3)?;
    let req_timelock = args.u64(2).ok_or(-3)?;
    let sig_m = args.dynamic_bytes(3).ok_or(-3)?;

    let self_addr = context::self_address();
    if new_desc.is_empty()
        || new_desc.len() > 256
        || new_delegate == self_addr
        || sig_m.len() != 65
        || req_timelock > MAX_MASTER_EMERG_TIMELOCK_BLOCKS
    {
        return Err(-23);
    }
    let _ = PasskeySlotRec::parse_init_desc(new_desc, context::block_number())?;
    let eff_timelock = req_timelock.max(MIN_MASTER_EMERG_TIMELOCK_BLOCKS);

    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    let desc_hash = hps_sdk::crypto::keccak256_host(new_desc);
    let mut pre = [0u8; 18 + 16 + 20 + 8 + 32 + 20 + 8];
    pre[0..18].copy_from_slice(b"SLX_MASTER_EMERG_1");
    pre[18..34].copy_from_slice(&context::chain_id());
    pre[34..54].copy_from_slice(&self_addr);
    pre[54..62].copy_from_slice(&pk_nonce.to_be_bytes());
    pre[62..94].copy_from_slice(&desc_hash);
    pre[94..114].copy_from_slice(&new_delegate);
    pre[114..122].copy_from_slice(&req_timelock.to_be_bytes());
    let chal32 = hps_sdk::crypto::sha256(&pre);

    let mut sig65 = [0u8; 65];
    sig65.copy_from_slice(sig_m);
    if !hps_sdk::crypto::verify_secp256k1_eoa(&master_addr, &chal32, &sig65) {
        return Err(-42);
    }
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));

    let prev_sid = MasterEmergRec::load().map(|r| r.session_id).unwrap_or(0);
    let session_id = prev_sid.saturating_add(1);
    let now = context::block_number();
    let unlock_block = now.saturating_add(eff_timelock);
    let mut desc_buf = [0u8; 256];
    desc_buf[..new_desc.len()].copy_from_slice(new_desc);
    let rec = MasterEmergRec {
        status: MASTER_EMERG_TIMELOCKED,
        session_id,
        initiated_block: now,
        unlock_block,
        new_delegate,
        desc_len: new_desc.len() as u16,
        new_desc: desc_buf,
    };
    rec.save();

    events::emit(
        &[
            EV_MASTER_EMERG_INITIATED,
            u64_topic_id(session_id),
            u64_topic_id(unlock_block),
            addr_topic(&new_delegate),
        ],
        &[],
    );
    ret::write_u64_word(session_id);
    Ok(())
}

fn handle_cancel_master_emergency_recovery(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let mut rec = MasterEmergRec::load().ok_or(-38)?;
    if rec.status != MASTER_EMERG_TIMELOCKED {
        return Err(-38);
    }
    let auth_slot = args.u64(0).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(1).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(2).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(3).ok_or(-3)?;

    let self_addr = context::self_address();
    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    let mut pre = [0u8; 19 + 16 + 20 + 8 + 8];
    pre[0..19].copy_from_slice(b"SLX_MASTER_CANCEL_1");
    pre[19..35].copy_from_slice(&context::chain_id());
    pre[35..55].copy_from_slice(&self_addr);
    pre[55..63].copy_from_slice(&pk_nonce.to_be_bytes());
    pre[63..71].copy_from_slice(&rec.session_id.to_be_bytes());
    let chal32 = hps_sdk::crypto::sha256(&pre);

    let matched = verify_passkey_and_maybe_commit(
        auth_slot,
        &chal32,
        auth_data,
        client_data_json,
        sig_raw,
        true,
    )?;
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));

    rec.status = MASTER_EMERG_CANCELLED;
    rec.save();

    events::emit(
        &[
            EV_MASTER_EMERG_CANCELLED,
            u64_topic_id(rec.session_id),
            u64_topic_id(matched as u64),
        ],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_finalize_master_emergency_recovery(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let mut rec = MasterEmergRec::load().ok_or(-38)?;
    if rec.status != MASTER_EMERG_TIMELOCKED {
        return Err(-21);
    }
    let now = context::block_number();
    if now < rec.unlock_block {
        return Err(-39);
    }

    let dl = rec.desc_len as usize;
    let new_slot = PasskeySlotRec::parse_init_desc(&rec.new_desc[..dl], now)?;

    revoke_all_passkeys_internal();
    let self_addr = context::self_address();
    storage::set_address(KEY_OWNER, &self_addr);

    let next_ep = storage::get_u64(KEY_DELEGATE_EPOCH).saturating_add(1);
    storage::set_u64(KEY_DELEGATE_EPOCH, next_ep);

    new_slot.save(0);
    if rec.new_delegate != [0u8; 20] && rec.new_delegate != self_addr {
        let dk = delegate_key(&rec.new_delegate);
        storage::set_u64(dk.as_slice(), 1);
        events::emit(&[DELEGATE_UPDATED, addr_topic(&rec.new_delegate)], &[1u8]);
    }

    rec.status = MASTER_EMERG_FINALIZED;
    rec.save();

    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));

    events::emit(
        &[
            PASSKEY_ADDED,
            u64_topic_id(0),
            new_slot.cred_id_hash,
            addr_topic(&rec.new_delegate),
        ],
        &[],
    );
    events::emit(
        &[
            EV_MASTER_EMERG_FINALIZED,
            u64_topic_id(rec.session_id),
            addr_topic(&rec.new_delegate),
        ],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_get_master_recovery_info(_args: &CalldataReader) -> Result<(), i32> {
    let mut out = [0u8; 126];
    let master_addr = get_master_key_addr();
    out[0..20].copy_from_slice(&master_addr);

    let mut wrap_buf = [0u8; PRF_WRAPPED_E2EE_LEN];
    if let Some(wl) = storage::get_into(KEY_MASTER_WRAPPED_E2EE, &mut wrap_buf) {
        if wl == PRF_WRAPPED_E2EE_LEN {
            out[20] = PRF_WRAPPED_E2EE_LEN as u8;
            out[21..81].copy_from_slice(&wrap_buf);
        }
    }

    if let Some(rec) = MasterEmergRec::load() {
        out[81] = rec.status;
        out[82..90].copy_from_slice(&rec.session_id.to_be_bytes());
        out[90..98].copy_from_slice(&rec.initiated_block.to_be_bytes());
        out[98..106].copy_from_slice(&rec.unlock_block.to_be_bytes());
        out[106..126].copy_from_slice(&rec.new_delegate);
    }

    ret::write(&out);
    Ok(())
}

// ============================================================================
// Abstracted Legal-Personhood (`NATURAL_PERSON` vs `BODY_CORPORATE`) &
// Pre-Deployed Natural-Person Pending-Takeover Lifecycle
// ============================================================================

/// Pre-deploy a Natural Person `Identity` HFS on behalf of an intended human owner:
/// - Records `handle`, `nickname`, `fullName`, and `takeoverVerifier` (`secp256k1` verifier address
///   derived from the intended owner's claim secret — zero plaintext secret stored on-chain).
/// - Leaves `KEY_OWNER = [0u8; 20]`, `0` passkeys, `0` delegates, and `lifecycleState = IDENTITY_STATE_PENDING_TAKEOVER (1)`.
/// - All outbound calls (`execute`, `approveAuth`, `transferAsset`, `setDelegate`, etc.) strictly
///   revert with `ERR_IDENTITY_PENDING_TAKEOVER (-48)` until `claimNaturalPersonOwnership` succeeds.
fn handle_initialize_pending_natural_person(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-22);
    }
    let handle_str = args.dynamic_bytes(0).ok_or(-3)?;
    let nick_str = args.dynamic_bytes(1).ok_or(-3)?;
    let full_name = args.dynamic_bytes(2).ok_or(-3)?;
    let takeover_verifier = args.address(3).ok_or(-3)?;

    let self_addr = context::self_address();
    if handle_str.is_empty()
        || handle_str.len() > 64
        || nick_str.is_empty()
        || nick_str.len() > 32
        || full_name.len() > MAX_PROFILE_FIELD_LEN
        || takeover_verifier == [0u8; 20]
        || takeover_verifier == self_addr
    {
        return Err(-23);
    }

    storage::set_u64(KEY_PERSON_TYPE, PERSON_TYPE_NATURAL);
    storage::set_u64(KEY_LIFECYCLE_STATE, IDENTITY_STATE_PENDING_TAKEOVER);
    storage::set_address(KEY_OWNER, &[0u8; 20]);
    storage::set_address(KEY_TAKEOVER_VERIFIER, &takeover_verifier);
    storage::set(KEY_HANDLE, handle_str);
    storage::set(KEY_NICKNAME, nick_str);
    if !full_name.is_empty() {
        storage::set(KEY_FULL_NAME, full_name);
    }
    storage::set_u64(KEY_INIT, 1);

    events::emit(
        &[
            EV_PROVISIONED_PENDING_TAKEOVER,
            addr_topic(&self_addr),
            addr_topic(&takeover_verifier),
        ],
        nick_str,
    );
    ret::write_bool(true);
    Ok(())
}

/// Claim ownership of and activate a pre-deployed `PENDING_TAKEOVER` Natural Person `Identity`:
/// - Verifies a 65-byte `secp256k1` signature (`takeoverSig65`) against `KEY_TAKEOVER_VERIFIER`
///   over the domain-separated takeover payload (binding `chain_id`, `self_addr`, `sessionDelegate`,
///   `secpPub64`, `edPub32`, `hybridKemEk1600`, `passkeyDesc`, `masterAddr`, and `masterWrapped60`).
/// - Permanently wipes `KEY_TAKEOVER_VERIFIER` (`[0u8; 20]`).
/// - Installs WebAuthn Passkey custody (if `passkeyDesc` provided) or `sessionDelegate` owner custody,
///   stores encryption keys (`secp256k1`, `Ed25519`, and optional `1600B` `ML-KEM-1024 + X25519`),
///   and transitions `lifecycleState` to `IDENTITY_STATE_ACTIVE (2)`.
fn handle_claim_natural_person_ownership(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if get_person_type_internal() != PERSON_TYPE_NATURAL {
        return Err(ERR_NOT_NATURAL_PERSON);
    }
    if storage::get_u64(KEY_LIFECYCLE_STATE) != IDENTITY_STATE_PENDING_TAKEOVER {
        return Err(-22);
    }
    let verifier = storage::get_address(KEY_TAKEOVER_VERIFIER).unwrap_or([0u8; 20]);
    if verifier == [0u8; 20] {
        return Err(ERR_INVALID_TAKEOVER_PROOF);
    }

    let session_delegate = args.address(0).ok_or(-3)?;
    let secp_pub64 = args.dynamic_bytes(1).ok_or(-3)?;
    let ed_pub32 = args.bytes32(2).ok_or(-3)?;
    let hybrid_kem_ek = args.dynamic_bytes(3).ok_or(-3)?;
    let passkey_desc = args.dynamic_bytes(4).ok_or(-3)?;
    let master_addr = args.address(5).ok_or(-3)?;
    let master_wrapped60 = args.dynamic_bytes(6).ok_or(-3)?;
    let takeover_sig = args.dynamic_bytes(7).ok_or(-3)?;

    let self_addr = context::self_address();
    if takeover_sig.len() != 65 || session_delegate == self_addr || master_addr == self_addr {
        return Err(-23);
    }
    if !hybrid_kem_ek.is_empty() && hybrid_kem_ek.len() != HYBRID_KEM_EK_LEN {
        return Err(-23);
    }
    if !master_wrapped60.is_empty() && master_wrapped60.len() != PRF_WRAPPED_E2EE_LEN {
        return Err(-23);
    }
    if passkey_desc.is_empty() && session_delegate == [0u8; 20] {
        return Err(-23);
    }

    let secp_hash = hps_sdk::crypto::keccak256_host(secp_pub64);
    let kem_hash = hps_sdk::crypto::keccak256_host(hybrid_kem_ek);
    let pk_hash = hps_sdk::crypto::keccak256_host(passkey_desc);
    let mw_hash = hps_sdk::crypto::keccak256_host(master_wrapped60);

    // Domain-separated takeover digest (23 + 16 + 20 + 20 + 32 + 32 + 32 + 32 + 20 + 32 = 259 bytes)
    let mut pre = [0u8; 259];
    pre[0..23].copy_from_slice(b"SLX_NATURAL_TAKEOVER_V1");
    pre[23..39].copy_from_slice(&context::chain_id());
    pre[39..59].copy_from_slice(&self_addr);
    pre[59..79].copy_from_slice(&session_delegate);
    pre[79..111].copy_from_slice(&secp_hash);
    pre[111..143].copy_from_slice(&ed_pub32);
    pre[143..175].copy_from_slice(&kem_hash);
    pre[175..207].copy_from_slice(&pk_hash);
    pre[207..227].copy_from_slice(&master_addr);
    pre[227..259].copy_from_slice(&mw_hash);
    let digest = hps_sdk::crypto::keccak256_host(&pre);

    let mut sig65 = [0u8; 65];
    sig65.copy_from_slice(takeover_sig);
    if !hps_sdk::crypto::verify_secp256k1_eoa(&verifier, &digest, &sig65) {
        return Err(ERR_INVALID_TAKEOVER_PROOF);
    }

    store_validated_encryption_keys(&self_addr, secp_pub64, &ed_pub32)?;
    if hybrid_kem_ek.len() == HYBRID_KEM_EK_LEN {
        storage::set(KEY_HYBRID_KEM_EK, hybrid_kem_ek);
    }

    if !passkey_desc.is_empty() {
        let slot0 = PasskeySlotRec::parse_init_desc(passkey_desc, context::block_number())?;
        storage::set_address(KEY_OWNER, &self_addr);
        slot0.save(0);
        if master_addr != [0u8; 20] {
            store_master_key_and_wrap(&master_addr, master_wrapped60)?;
        }
        if session_delegate != [0u8; 20] {
            let dk = delegate_key(&session_delegate);
            storage::set_u64(dk.as_slice(), 1);
            events::emit(&[DELEGATE_UPDATED, addr_topic(&session_delegate)], &[1u8]);
        }
        events::emit(
            &[
                PASSKEY_ADDED,
                u64_topic_id(0),
                slot0.cred_id_hash,
                addr_topic(&session_delegate),
            ],
            &[],
        );
    } else {
        storage::set_address(KEY_OWNER, &session_delegate);
        if master_addr != [0u8; 20] {
            store_master_key_and_wrap(&master_addr, master_wrapped60)?;
        }
    }

    // Permanently wipe takeover verifier & activate Identity!
    storage::set_address(KEY_TAKEOVER_VERIFIER, &[0u8; 20]);
    storage::set_u64(KEY_LIFECYCLE_STATE, IDENTITY_STATE_ACTIVE);

    events::emit(
        &[
            EV_NATURAL_IDENTITY_CLAIMED,
            addr_topic(&self_addr),
            addr_topic(&session_delegate),
        ],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

/// Atomically claims a pre-deployed `PENDING_TAKEOVER` Natural Person `Identity`, stores optional
/// sealed contact fields, activates the Identity in `uniqueIdReg`, and optionally ratifies a
/// single-founder `pendingCharter` (`activateCharter(ZERO_ADDR)`) + activates `associatedCorpId`.
fn handle_claim_natural_person_and_activate(args: &CalldataReader) -> Result<(), i32> {
    let full_name = args.dynamic_bytes(8).ok_or(-3)?;
    let billing_addr = args.dynamic_bytes(9).ok_or(-3)?;
    let shipping_addr = args.dynamic_bytes(10).ok_or(-3)?;
    let unique_id_reg = args.address(11).ok_or(-3)?;
    let pending_charter = args.address(12).ok_or(-3)?;
    let assoc_corp_id = args.address(13).ok_or(-3)?;

    let self_addr = context::self_address();
    if unique_id_reg == self_addr || pending_charter == self_addr || assoc_corp_id == self_addr {
        return Err(-23);
    }

    handle_claim_natural_person_ownership(args)?;

    if !full_name.is_empty() || !billing_addr.is_empty() || !shipping_addr.is_empty() {
        let owner = storage::get_address(KEY_OWNER).unwrap_or(self_addr);
        store_contact_fields_internal(&owner, full_name, billing_addr, shipping_addr)?;
    }

    if unique_id_reg != [0u8; 20] {
        let act_cd = CallEncoder::<64>::new(const { selector("activateClaimedIdentity(address)") })
            .push_address(&self_addr);
        let _ = call::call_raw(&unique_id_reg, act_cd.as_slice())?;
    }

    if pending_charter != [0u8; 20] {
        guard_and_promote_outbound_hfs(&pending_charter)?;
        let rat_cd = CallEncoder::<64>::new(const { selector("activateCharter(address)") })
            .push_address(&[0u8; 20]);
        let _ = call::call_raw(&pending_charter, rat_cd.as_slice())?;
        promote_pending_hfs_if_any(&pending_charter);

        if assoc_corp_id != [0u8; 20] && unique_id_reg != [0u8; 20] {
            let act_corp_cd =
                CallEncoder::<64>::new(const { selector("activateClaimedIdentity(address)") })
                    .push_address(&assoc_corp_id);
            let _ = call::call_raw(&unique_id_reg, act_corp_cd.as_slice())?;
        }
    }

    ret::write_bool(true);
    Ok(())
}

/// Initialize a `BODY_CORPORATE` (`personType = 2`) `Identity` HFS owned by a `CorporateCharter` HFS:
/// - `isActive()` dynamically mirrors `CorporateCharter.isActive()` (so the Body Corporate Identity
///   remains dormant while its `CorporateCharter` is `PENDING_RATIFICATION` and activates automatically
///   upon the First Shareholder Resolution!).
/// - Outbound actions can be executed either via formal `executeWithCharterAuth` resolutions OR via
///   live `CorporateCharter` consented Directors / appointed Executive Officers (`ROLE_CEO`, `ROLE_COO`,
///   `ROLE_CTO`, `ROLE_TREASURY_MANAGER`, `ROLE_DATA_ROOM_ADMIN`).
fn handle_initialize_body_corporate(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-22);
    }
    let charter = args.address(0).ok_or(-3)?;
    let registry = args.address(1).ok_or(-3)?;
    let handle_str = args.dynamic_bytes(2).ok_or(-3)?;
    let nick_str = args.dynamic_bytes(3).ok_or(-3)?;
    let entity_name = args.dynamic_bytes(4).ok_or(-3)?;
    let secp_pub64 = args.dynamic_bytes(5).ok_or(-3)?;
    let ed_pub32 = args.bytes32(6).ok_or(-3)?;
    let hybrid_kem_ek = args.dynamic_bytes(7).ok_or(-3)?;

    let self_addr = context::self_address();
    if charter == [0u8; 20]
        || charter == self_addr
        || !has_deployed_wasm(&charter)
        || registry == [0u8; 20]
        || handle_str.is_empty()
        || handle_str.len() > 64
        || nick_str.is_empty()
        || nick_str.len() > 32
        || entity_name.len() > MAX_PROFILE_FIELD_LEN
    {
        return Err(-23);
    }
    if !hybrid_kem_ek.is_empty() && hybrid_kem_ek.len() != HYBRID_KEM_EK_LEN {
        return Err(-23);
    }
    if !secp_pub64.is_empty() {
        store_validated_encryption_keys(&charter, secp_pub64, &ed_pub32)?;
    }
    if hybrid_kem_ek.len() == HYBRID_KEM_EK_LEN {
        storage::set(KEY_HYBRID_KEM_EK, hybrid_kem_ek);
    }

    storage::set_u64(KEY_PERSON_TYPE, PERSON_TYPE_CORPORATE);
    storage::set_address(KEY_OWNER, &charter);
    storage::set_address(KEY_CORP_CHARTER, &charter);
    storage::set_address(KEY_CORP_REGISTRY, &registry);
    storage::set(KEY_HANDLE, handle_str);
    storage::set(KEY_NICKNAME, nick_str);
    if !entity_name.is_empty() {
        storage::set(KEY_FULL_NAME, entity_name);
    }
    storage::set_u64(KEY_INIT, 1);

    events::emit(
        &[
            EV_BODY_CORPORATE_INITIALIZED,
            addr_topic(&self_addr),
            addr_topic(&charter),
        ],
        nick_str,
    );
    ret::write_bool(true);
    Ok(())
}

/// Execute an outbound call from a `BODY_CORPORATE` `Identity` routed via its owning `CorporateCharter`
/// (or consuming a finalized Charter `Authorization` HFS when invoked by `CorporateCharter`).
fn handle_execute_with_charter_auth(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if get_person_type_internal() != PERSON_TYPE_CORPORATE {
        return Err(ERR_NOT_BODY_CORPORATE);
    }
    if !is_identity_active() {
        return Err(ERR_IDENTITY_PENDING_TAKEOVER);
    }
    let charter = storage::get_address(KEY_CORP_CHARTER).ok_or(-20)?;
    let caller = context::msg_sender();
    if caller != charter {
        return Err(-21);
    }
    let target = args.address(0).ok_or(-3)?;
    let sub_cd = args.dynamic_bytes(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;
    let self_addr = context::self_address();
    if target == [0u8; 20] || target == self_addr || target == charter || sub_cd.len() < 4 {
        return Err(-25);
    }

    if auth_obj != [0u8; 20] {
        let registry = storage::get_address(KEY_CORP_REGISTRY).ok_or(-20)?;
        let sel = [sub_cd[0], sub_cd[1], sub_cd[2], sub_cd[3]];
        let mut policy_id = POLICY_BOARD_RESOLUTION;
        let mut q_buf = [0u8; 68];
        q_buf[0..4].copy_from_slice(&const { selector("getFunctionAuth(address,bytes4)") });
        q_buf[16..36].copy_from_slice(&target);
        q_buf[36..40].copy_from_slice(&sel);
        if let Ok(raw) = call::static_call_raw(&charter, &q_buf) {
            if raw.len() >= 32 && raw[0..32] != [0u8; 32] {
                policy_id.copy_from_slice(&raw[0..32]);
            }
        }
        let action_hash = ActionHasher::<160>::new(&self_addr, &TAG_CORP_EXECUTE)
            .push_address(&target)
            .push_bytes_digest(sub_cd)
            .finish();
        verify_and_consume_auth(&registry, &auth_obj, &charter, &policy_id, &action_hash, &caller)?;
    }

    let sel = [sub_cd[0], sub_cd[1], sub_cd[2], sub_cd[3]];
    guard_and_promote_outbound_hfs(&target)?;
    let out = call::call_raw(&target, sub_cd)?;
    ret::write(out);
    promote_pending_hfs_if_any(&target);
    events::emit(&[EXECUTED_CALL, addr_topic(&target)], &sel);
    Ok(())
}

fn handle_execute_batch_with_charter_auth(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if get_person_type_internal() != PERSON_TYPE_CORPORATE {
        return Err(ERR_NOT_BODY_CORPORATE);
    }
    if !is_identity_active() {
        return Err(ERR_IDENTITY_PENDING_TAKEOVER);
    }
    let charter = storage::get_address(KEY_CORP_CHARTER).ok_or(-20)?;
    let caller = context::msg_sender();
    if caller != charter {
        return Err(-21);
    }
    let packed_calls = args.dynamic_bytes(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;

    if auth_obj != [0u8; 20] {
        let self_addr = context::self_address();
        let registry = storage::get_address(KEY_CORP_REGISTRY).ok_or(-20)?;
        let action_hash = ActionHasher::<160>::new(&self_addr, &TAG_CORP_EXECUTE)
            .push_address(&[0u8; 20])
            .push_bytes_digest(packed_calls)
            .finish();
        verify_and_consume_auth(
            &registry,
            &auth_obj,
            &charter,
            &POLICY_BOARD_RESOLUTION,
            &action_hash,
            &caller,
        )?;
    }
    execute_batch_internal(packed_calls, false, true)
}

/// Store or clear a PQ-wrapped (`ML-KEM-1024 + X25519` / `secp256k1`) corporate E2EE key envelope
/// for an appointed Director or Executive Officer's Natural Person `Identity`.
fn handle_set_corporate_officer_key_seal(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if get_person_type_internal() != PERSON_TYPE_CORPORATE {
        return Err(ERR_NOT_BODY_CORPORATE);
    }
    require_authorized()?;
    let officer_id = args.address(0).ok_or(-3)?;
    let sealed_bytes = args.dynamic_bytes(1).ok_or(-3)?;
    if officer_id == [0u8; 20] || sealed_bytes.len() > MAX_CORP_KEY_SEAL_LEN {
        return Err(-23);
    }
    let k = corp_key_seal_key(&officer_id);
    storage::set(k.as_slice(), sealed_bytes);
    events::emit(
        &[
            EV_CORP_OFFICER_KEY_SEALED,
            addr_topic(&officer_id),
            u64_topic_id(sealed_bytes.len() as u64),
        ],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_get_corporate_officer_key_seal(args: &CalldataReader) -> Result<(), i32> {
    let officer_id = args.address(0).ok_or(-3)?;
    let k = corp_key_seal_key(&officer_id);
    let mut buf = [0u8; MAX_CORP_KEY_SEAL_LEN];
    let n = storage::get_into(k.as_slice(), &mut buf).unwrap_or(0);
    // ABI-encode dynamic `bytes`
    let pad = (32 - (n % 32)) % 32;
    let total = 64 + n + pad;
    unsafe {
        ID_VIEW_OUT[..total].fill(0);
        ID_VIEW_OUT[31] = 32;
        ID_VIEW_OUT[56..64].copy_from_slice(&(n as u64).to_be_bytes());
        ID_VIEW_OUT[64..64 + n].copy_from_slice(&buf[..n]);
        ret::write(&ID_VIEW_OUT[..total]);
    }
    Ok(())
}

fn handle_person_type(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(get_person_type_internal());
    Ok(())
}

fn handle_lifecycle_state(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(get_lifecycle_state_internal());
    Ok(())
}

fn handle_is_active(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_bool(is_identity_active());
    Ok(())
}

fn handle_takeover_verifier(_args: &CalldataReader) -> Result<(), i32> {
    let v = storage::get_address(KEY_TAKEOVER_VERIFIER).unwrap_or([0u8; 20]);
    ret::write_address(&v);
    Ok(())
}

fn handle_corporate_charter(_args: &CalldataReader) -> Result<(), i32> {
    let c = storage::get_address(KEY_CORP_CHARTER).unwrap_or([0u8; 20]);
    ret::write_address(&c);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::mock;

    fn init_identity_cd(owner: [u8; 20], handle: &[u8]) -> Vec<u8> {
        let mut cd = Vec::new();
        cd.extend_from_slice(&const { selector("initialize(address,string)") });
        let mut ow = [0u8; 32];
        ow[12..32].copy_from_slice(&owner);
        cd.extend_from_slice(&ow);
        let mut off = [0u8; 32];
        off[31] = 0x40;
        cd.extend_from_slice(&off);
        let mut lw = [0u8; 32];
        lw[24..32].copy_from_slice(&(handle.len() as u64).to_be_bytes());
        cd.extend_from_slice(&lw);
        cd.extend_from_slice(handle);
        cd.resize(cd.len() + (32 - handle.len() % 32) % 32, 0);
        cd
    }

    #[test]
    fn owner_and_delegates_authorize_cleanly() {
        mock::reset();
        let id_hps = [0xAA; 20];
        let owner_eoa = [0x01; 20];
        let delegate_eoa = [0x02; 20];
        let stranger = [0x99; 20];
        mock::register_hps(id_hps, dispatch_calldata);

        mock::transact_as(owner_eoa, id_hps, &init_identity_cd(owner_eoa, b"alice.id")).unwrap();

        let q_stranger =
            CallEncoder::<64>::new(const { selector("isAuthorized(address)") }).push_address(&stranger);
        assert_eq!(
            mock::transact_as(owner_eoa, id_hps, q_stranger.as_slice()).unwrap()[31],
            0
        );

        let set_del = CallEncoder::<96>::new(const { selector("setDelegate(address,bool)") })
            .push_address(&delegate_eoa)
            .push_bool(true);
        assert_eq!(
            mock::transact_as(stranger, id_hps, set_del.as_slice()),
            Err(-21)
        );

        mock::transact_as(owner_eoa, id_hps, set_del.as_slice()).unwrap();
        let q_del =
            CallEncoder::<64>::new(const { selector("isAuthorized(address)") }).push_address(&delegate_eoa);
        assert_eq!(
            mock::transact_as(owner_eoa, id_hps, q_del.as_slice()).unwrap()[31],
            1
        );
    }

    fn encode_notify_hfs(hfs_addr: [u8; 20], type_id: [u8; 32], label: &[u8]) -> Vec<u8> {
        let mut cd = Vec::new();
        cd.extend_from_slice(&const { selector("notifyHfsAssociation(address,bytes32,string)") });
        let mut w0 = [0u8; 32];
        w0[12..32].copy_from_slice(&hfs_addr);
        cd.extend_from_slice(&w0);
        cd.extend_from_slice(&type_id);
        let mut w2 = [0u8; 32];
        w2[24..32].copy_from_slice(&96u64.to_be_bytes());
        cd.extend_from_slice(&w2);
        let mut lw = [0u8; 32];
        lw[24..32].copy_from_slice(&(label.len() as u64).to_be_bytes());
        cd.extend_from_slice(&lw);
        cd.extend_from_slice(label);
        cd.resize(cd.len() + (32 - label.len() % 32) % 32, 0);
        cd
    }

    fn encode_set_hfs(
        hfs_addr: [u8; 20],
        type_id: [u8; 32],
        status: u64,
        label: &[u8],
    ) -> Vec<u8> {
        let mut cd = Vec::new();
        cd.extend_from_slice(
            &const { selector("setHfsAssociation(address,bytes32,uint64,string)") },
        );
        let mut w0 = [0u8; 32];
        w0[12..32].copy_from_slice(&hfs_addr);
        cd.extend_from_slice(&w0);
        cd.extend_from_slice(&type_id);
        let mut w2 = [0u8; 32];
        w2[24..32].copy_from_slice(&status.to_be_bytes());
        cd.extend_from_slice(&w2);
        let mut w3 = [0u8; 32];
        w3[24..32].copy_from_slice(&128u64.to_be_bytes());
        cd.extend_from_slice(&w3);
        let mut lw = [0u8; 32];
        lw[24..32].copy_from_slice(&(label.len() as u64).to_be_bytes());
        cd.extend_from_slice(&lw);
        cd.extend_from_slice(label);
        cd.resize(cd.len() + (32 - label.len() % 32) % 32, 0);
        cd
    }

    fn encode_exec(target: [u8; 20], inner: &[u8]) -> Vec<u8> {
        let mut cd = Vec::new();
        cd.extend_from_slice(&const { selector("execute(address,bytes)") });
        let mut w0 = [0u8; 32];
        w0[12..32].copy_from_slice(&target);
        cd.extend_from_slice(&w0);
        let mut w1 = [0u8; 32];
        w1[24..32].copy_from_slice(&64u64.to_be_bytes());
        cd.extend_from_slice(&w1);
        let mut lw = [0u8; 32];
        lw[24..32].copy_from_slice(&(inner.len() as u64).to_be_bytes());
        cd.extend_from_slice(&lw);
        cd.extend_from_slice(inner);
        cd.resize(cd.len() + (32 - inner.len() % 32) % 32, 0);
        cd
    }

    fn dummy_target_hps(_cd: &[u8]) -> i32 {
        ret::write_u64_word(42);
        0
    }

    #[test]
    fn hfs_whitelist_states_firewall_and_inbound_spam_isolation() {
        mock::reset();
        let id_hps = [0xAA; 20];
        let owner_eoa = [0x01; 20];
        let spammer_eoa = [0x66; 20];
        let valid_charter = [0xC1; 20];
        let invited_charter = [0xC2; 20];
        let spam_charter = [0xC3; 20];
        let fake_eoa = [0xEE; 20];

        mock::register_hps(id_hps, dispatch_calldata);
        mock::register_hps(valid_charter, dummy_target_hps);
        mock::register_hps(invited_charter, dummy_target_hps);
        mock::register_hps(spam_charter, dummy_target_hps);
        mock::set_block_number(90_000);

        mock::transact_as(owner_eoa, id_hps, &init_identity_cd(owner_eoa, b"alice.id")).unwrap();

        let mut t_chr = [0u8; 32];
        t_chr[..17].copy_from_slice(b"CORPORATE_CHARTER");

        // 1. Rejects non-WASM EOA addresses in notifyHfsAssociation (-28)
        assert_eq!(
            mock::transact_as(
                spammer_eoa,
                id_hps,
                &encode_notify_hfs(fake_eoa, t_chr, b"Fake EOA")
            ),
            Err(-28)
        );

        // 2. External caller notifying `invited_charter` & `spam_charter` records PENDING (1)
        let r_inv = mock::transact_as(
            spammer_eoa,
            id_hps,
            &encode_notify_hfs(invited_charter, t_chr, b"Invited Venture Pte. Ltd."),
        )
        .unwrap();
        assert_eq!(r_inv[31], HFS_STATUS_PENDING);

        let r_spm = mock::transact_as(
            spammer_eoa,
            id_hps,
            &encode_notify_hfs(spam_charter, t_chr, b"Phishing Airdrop Corp"),
        )
        .unwrap();
        assert_eq!(r_spm[31], HFS_STATUS_PENDING);

        // 3. Owner explicitly whitelists `valid_charter` (2) and blocks `spam_charter` (3)
        mock::transact_as(
            owner_eoa,
            id_hps,
            &encode_set_hfs(
                valid_charter,
                t_chr,
                HFS_STATUS_WHITELISTED as u64,
                b"Sovereign Robotics Pte. Ltd.",
            ),
        )
        .unwrap();
        mock::transact_as(
            owner_eoa,
            id_hps,
            &encode_set_hfs(spam_charter, [0u8; 32], HFS_STATUS_SPAM as u64, b""),
        )
        .unwrap();

        // 4. Spammer CANNOT overwrite SPAM (3) or WHITELISTED (2) back to PENDING!
        let r_retry = mock::transact_as(
            spammer_eoa,
            id_hps,
            &encode_notify_hfs(spam_charter, t_chr, b"Try Overwrite"),
        )
        .unwrap();
        assert_eq!(r_retry[31], HFS_STATUS_SPAM);

        // 5. On-chain firewall blocks `execute` to `spam_charter` (-29)!
        let ping_cd = [0x11, 0x22, 0x33, 0x44];
        assert_eq!(
            mock::transact_as(owner_eoa, id_hps, &encode_exec(spam_charter, &ping_cd)),
            Err(-29)
        );

        // 6. Calling `execute` on `invited_charter` (currently PENDING = 1) succeeds AND auto-promotes to WHITELISTED (2)!
        mock::transact_as(owner_eoa, id_hps, &encode_exec(invited_charter, &ping_cd)).unwrap();
        let q_inv = CallEncoder::<64>::new(const { selector("getHfsAssociationStatus(address)") })
            .push_address(&invited_charter);
        assert_eq!(
            mock::transact_as(owner_eoa, id_hps, q_inv.as_slice()).unwrap()[31],
            HFS_STATUS_WHITELISTED
        );

        // 7. Slice query returns all 3 entries with preserved labels & exact states
        let q_slice = CallEncoder::<96>::new(
            const { selector("getHfsAssociationsSlice(uint64,uint64)") },
        )
        .push_u64(0)
        .push_u64(32);
        let raw = mock::transact_as(owner_eoa, id_hps, q_slice.as_slice()).unwrap();
        let total = u64::from_be_bytes(raw[0..8].try_into().unwrap());
        let returned = u64::from_be_bytes(raw[8..16].try_into().unwrap());
        assert_eq!(total, 3);
        assert_eq!(returned, 3);
        assert_eq!(raw[16 + 8], HFS_STATUS_WHITELISTED); // invited_charter promoted to 2!
    }

    #[test]
    fn v3_encryption_keys_registration_and_ownership_rotation_clear() {
        mock::reset();
        let owner_a = [0x61u8; 20];
        let stranger = [0x99u8; 20];
        let id_hps = [0x71u8; 20];
        mock::register_hps_with_code_hash(id_hps, [0xd1; 32], dispatch_calldata);

        let secp_a = [0x44u8; 64];
        let (_sk_a, ed_a) = hps_sdk::vrf::mock_crypto::derive_ed25519_keypair(&[0x12; 32], &id_hps);

        // Initialize directly with encryption keys
        let mut init_cd = Vec::new();
        init_cd.extend_from_slice(&selector(
            "initializeWithKeys(address,string,string,bytes,bytes32)",
        ));
        let mut w_owner = [0u8; 32];
        w_owner[12..32].copy_from_slice(&owner_a);
        init_cd.extend_from_slice(&w_owner);
        // 5 head words = 160 bytes -> handle @ 160 (64B), nick @ 224 (64B), secp @ 288 (96B)
        let mut w_off = [0u8; 32];
        w_off[24..32].copy_from_slice(&160u64.to_be_bytes());
        init_cd.extend_from_slice(&w_off);
        w_off[24..32].copy_from_slice(&224u64.to_be_bytes());
        init_cd.extend_from_slice(&w_off);
        w_off[24..32].copy_from_slice(&288u64.to_be_bytes());
        init_cd.extend_from_slice(&w_off);
        init_cd.extend_from_slice(&ed_a);
        // tail 1: "alice.id" (8B)
        let mut t_len = [0u8; 32];
        t_len[24..32].copy_from_slice(&8u64.to_be_bytes());
        init_cd.extend_from_slice(&t_len);
        let mut t_val = [0u8; 32];
        t_val[0..8].copy_from_slice(b"alice.id");
        init_cd.extend_from_slice(&t_val);
        // tail 2: "Alice" (5B)
        t_len[24..32].copy_from_slice(&5u64.to_be_bytes());
        init_cd.extend_from_slice(&t_len);
        t_val = [0u8; 32];
        t_val[0..5].copy_from_slice(b"Alice");
        init_cd.extend_from_slice(&t_val);
        // tail 3: secp_a (64B)
        t_len[24..32].copy_from_slice(&64u64.to_be_bytes());
        init_cd.extend_from_slice(&t_len);
        init_cd.extend_from_slice(&secp_a);

        mock::transact_as(owner_a, id_hps, &init_cd).unwrap();

        let keys_raw =
            mock::transact_as(stranger, id_hps, &selector("encryptionKeys()")).unwrap();
        assert_eq!(keys_raw.len(), 96);
        assert_eq!(&keys_raw[0..64], &secp_a);
        assert_eq!(&keys_raw[64..96], &ed_a);

        // Stranger cannot overwrite keys
        let mut bad_set = Vec::new();
        bad_set.extend_from_slice(&selector("setEncryptionKeys(bytes,bytes32)"));
        w_off[24..32].copy_from_slice(&64u64.to_be_bytes());
        bad_set.extend_from_slice(&w_off);
        bad_set.extend_from_slice(&ed_a);
        bad_set.extend_from_slice(&t_len);
        bad_set.extend_from_slice(&[0x55u8; 64]);
        assert_eq!(mock::transact_as(stranger, id_hps, &bad_set), Err(-21));

    }

    #[test]
    fn identity_profile_fullname_and_addresses_update_anytime() {
        mock::reset();
        let alice_eoa = [0x42u8; 20];
        let alice_id = [0x99u8; 20];
        mock::register_hps_with_code_hash(alice_id, [0xd1; 32], dispatch_calldata);
        let secp64 = [0x44u8; 64];
        let (_sk, ed32) =
            hps_sdk::vrf::mock_crypto::derive_ed25519_keypair(&[0x12; 32], &alice_id);

        let push_dyn = |dst: &mut Vec<u8>, bytes: &[u8]| {
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
            dst.extend_from_slice(&lw);
            dst.extend_from_slice(bytes);
            dst.resize(dst.len() + (32 - bytes.len() % 32) % 32, 0);
        };

        // 1. Deploy & initialize with optional Full Name + Billing + Shipping Addresses
        let mut init_cd = Vec::new();
        init_cd.extend_from_slice(&selector(
            "initializeWithProfile(address,string,string,bytes,bytes32,string,string,string)",
        ));
        let mut head = Vec::new();
        let mut tail = Vec::new();
        let head_len = 8 * 32u64;

        let mut w_addr = [0u8; 32];
        w_addr[12..32].copy_from_slice(&alice_eoa);
        head.extend_from_slice(&w_addr);

        for dyn_arg in [b"mano.4242".as_slice(), b"Mano".as_slice(), &secp64[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(head_len + tail.len() as u64).to_be_bytes());
            head.extend_from_slice(&off);
            push_dyn(&mut tail, dyn_arg);
        }
        head.extend_from_slice(&ed32);
        for dyn_arg in [
            b"enc1:Mano FullName".as_slice(),
            b"enc1:10 Marina Blvd, Singapore 018983".as_slice(),
            b"enc1:80 Changi Rd, Singapore 419715".as_slice(),
        ] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(head_len + tail.len() as u64).to_be_bytes());
            head.extend_from_slice(&off);
            push_dyn(&mut tail, dyn_arg);
        }
        init_cd.extend_from_slice(&head);
        init_cd.extend_from_slice(&tail);

        mock::transact_as(alice_eoa, alice_id, &init_cd).unwrap();

        let ver = mock::transact_as(alice_eoa, alice_id, &selector("identityVersion()")).unwrap();
        assert_eq!(
            u64::from_be_bytes(ver[24..32].try_into().unwrap()),
            IDENTITY_ABI_VERSION
        );

        let fn_out = mock::transact_as(alice_eoa, alice_id, &selector("fullName()")).unwrap();
        let fn_len = u64::from_be_bytes(fn_out[56..64].try_into().unwrap()) as usize;
        assert_eq!(&fn_out[64..64 + fn_len], b"enc1:Mano FullName");

        // 2. Update Nickname, Full Name, Billing & Shipping Addresses anytime via `setProfile`
        let mut upd_cd = Vec::new();
        upd_cd.extend_from_slice(&selector("setProfile(string,string,string,string)"));
        let mut u_head = Vec::new();
        let mut u_tail = Vec::new();
        for dyn_arg in [
            b"AdmiralMano".as_slice(),
            b"enc1:Mano Updated Card Name".as_slice(),
            b"enc1:1 Raffles Place, Singapore 048616".as_slice(),
            b"enc1:1 Raffles Place, Singapore 048616".as_slice(),
        ] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(4 * 32 + u_tail.len() as u64).to_be_bytes());
            u_head.extend_from_slice(&off);
            push_dyn(&mut u_tail, dyn_arg);
        }
        upd_cd.extend_from_slice(&u_head);
        upd_cd.extend_from_slice(&u_tail);
        mock::transact_as(alice_eoa, alice_id, &upd_cd).unwrap();

        let nick_out = mock::transact_as(alice_eoa, alice_id, &selector("nickname()")).unwrap();
        let nick_len = u64::from_be_bytes(nick_out[56..64].try_into().unwrap()) as usize;
        assert_eq!(&nick_out[64..64 + nick_len], b"AdmiralMano");

        let ship_out =
            mock::transact_as(alice_eoa, alice_id, &selector("shippingAddress()")).unwrap();
        let ship_len = u64::from_be_bytes(ship_out[56..64].try_into().unwrap()) as usize;
        assert_eq!(
            &ship_out[64..64 + ship_len],
            b"enc1:1 Raffles Place, Singapore 048616"
        );
    }

    #[test]
    fn option_a_dual_key_quorum_and_master_emergency_recovery_lifecycle() {
        use hps_sdk::pq::slx_crypto::sovereign::{
            secp_eoa20_from_priv32, secp_sign_recoverable65,
        };

        mock::reset();
        let alice_id = [0xD8; 20];
        let sess1 = [0x11; 20];
        let sess2 = [0x22; 20];
        let sess3 = [0x33; 20];
        let rec_sess = [0x44; 20];
        let target_hps = [0x77; 20];

        mock::register_hps(alice_id, dispatch_calldata);
        mock::register_hps(target_hps, |_raw| {
            let sender = context::msg_sender();
            ret::write_address(&sender);
            0
        });
        let chain_id = [0x66u8; 16];
        mock::set_chain_id(chain_id);
        mock::set_block_number(100);

        let push_dyn = |buf: &mut Vec<u8>, bytes: &[u8]| {
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
            buf.extend_from_slice(&lw);
            buf.extend_from_slice(bytes);
            let pad = (32 - (bytes.len() % 32)) % 32;
            buf.extend(core::iter::repeat_n(0u8, pad));
        };

        let pack_desc = |pk64: &[u8; 64], cred_hash: [u8; 32], rp_hash: [u8; 32], lbl: &[u8], prf60: &[u8]| {
            let mut d = Vec::new();
            d.push(64u8);
            d.extend_from_slice(pk64);
            d.extend_from_slice(&cred_hash);
            d.extend_from_slice(&rp_hash);
            d.push(0x05);
            d.push(2);
            d.push(lbl.len() as u8);
            d.extend_from_slice(lbl);
            d.push(prf60.len() as u8);
            d.extend_from_slice(prf60);
            d
        };

        let sign_webauthn = |seed: &[u8; 32], rp_hash: [u8; 32], sign_count: u32, chal: &[u8; 32]| {
            let mut auth_data = Vec::with_capacity(37);
            auth_data.extend_from_slice(&rp_hash);
            auth_data.push(0x05);
            auth_data.extend_from_slice(&sign_count.to_be_bytes());
            let mut b64 = [0u8; 43];
            base64url_encode_32(chal, &mut b64);
            let mut cj = Vec::from(&b"{\"type\":\"webauthn.get\",\"challenge\":\""[..]);
            cj.extend_from_slice(&b64);
            cj.extend_from_slice(b"\",\"origin\":\"https://superlexicon.com\"}");
            let cj_hash = hps_sdk::crypto::sha256(&cj);
            let mut msg = Vec::with_capacity(69);
            msg.extend_from_slice(&auth_data);
            msg.extend_from_slice(&cj_hash);
            let (_pk, sig64) =
                hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(seed, &msg).unwrap();
            (auth_data, cj, sig64)
        };

        let pack_second_pk = |slot2: u8, ad2: &[u8], cj2: &[u8], sig2: &[u8; 64]| {
            let mut v = Vec::new();
            v.push(SECOND_FACTOR_PASSKEY);
            v.push(slot2);
            v.extend_from_slice(&(ad2.len() as u16).to_be_bytes());
            v.extend_from_slice(ad2);
            v.extend_from_slice(&(cj2.len() as u16).to_be_bytes());
            v.extend_from_slice(cj2);
            v.extend_from_slice(sig2);
            v
        };

        let pack_second_mk = |priv32: &[u8; 32], chal: &[u8; 32]| {
            let sig65 = secp_sign_recoverable65(priv32, chal).unwrap();
            let mut v = Vec::with_capacity(66);
            v.push(SECOND_FACTOR_MASTER_KEY);
            v.extend_from_slice(&sig65);
            v
        };

        let rp_hash = hps_sdk::crypto::sha256(b"superlexicon.com");
        let s_d0 = [0x10u8; 32];
        let s_d1 = [0x20u8; 32];
        let s_d2 = [0x30u8; 32];
        let s_dnew = [0x40u8; 32];
        let (pk0, _) = hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(&s_d0, b"0").unwrap();
        let (pk1, _) = hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(&s_d1, b"1").unwrap();
        let (pk2, _) = hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(&s_d2, b"2").unwrap();
        let (pk_new, _) = hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(&s_dnew, b"n").unwrap();

        let mk1_priv = [0x71u8; 32];
        let mk1_addr = secp_eoa20_from_priv32(&mk1_priv).unwrap();
        let mk1_wrap60 = [0xAAu8; PRF_WRAPPED_E2EE_LEN];

        let mk2_priv = [0x72u8; 32];
        let mk2_addr = secp_eoa20_from_priv32(&mk2_priv).unwrap();
        let mk2_wrap60 = [0xBBu8; PRF_WRAPPED_E2EE_LEN];

        let desc0 = pack_desc(&pk0, [0xC0u8; 32], rp_hash, b"MacBook TouchID", &[0x55u8; 60]);
        let desc1 = pack_desc(&pk1, [0xC1u8; 32], rp_hash, b"iPhone FaceID", &[0x56u8; 60]);
        let desc2 = pack_desc(&pk2, [0xC2u8; 32], rp_hash, b"YubiKey Bio", &[]);
        let desc_new = pack_desc(&pk_new, [0xC3u8; 32], rp_hash, b"Replacement Phone", &[0x57u8; 60]);

        let secp64 = [0x42u8; 64];
        let ed32 = ED25519_BASEPOINT_BYTES;

        // 1. Initialize with D_0 + Master Key M1
        let mut init_cd = Vec::from(&selector(
            "initializeWithPasskeyAndMaster(address,string,string,bytes,bytes32,string,string,string,bytes,address,bytes)",
        )[..]);
        let mut h = Vec::new();
        let mut t = Vec::new();
        let head_sz = 11 * 32usize;
        let mut w_s1 = [0u8; 32];
        w_s1[12..32].copy_from_slice(&sess1);
        h.extend_from_slice(&w_s1);
        for d in [&b"mano.v8"[..], &b"Mano"[..], &secp64[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&((head_sz + t.len()) as u64).to_be_bytes());
            h.extend_from_slice(&off);
            push_dyn(&mut t, d);
        }
        h.extend_from_slice(&ed32);
        for d in [&b""[..], &b""[..], &b""[..], &desc0[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&((head_sz + t.len()) as u64).to_be_bytes());
            h.extend_from_slice(&off);
            push_dyn(&mut t, d);
        }
        let mut w_mk1 = [0u8; 32];
        w_mk1[12..32].copy_from_slice(&mk1_addr);
        h.extend_from_slice(&w_mk1);
        let mut off_mw = [0u8; 32];
        off_mw[24..32].copy_from_slice(&((head_sz + t.len()) as u64).to_be_bytes());
        h.extend_from_slice(&off_mw);
        push_dyn(&mut t, &mk1_wrap60);
        init_cd.extend_from_slice(&h);
        init_cd.extend_from_slice(&t);
        mock::transact_as(sess1, alice_id, &init_cd).unwrap();

        let info0 = mock::transact_as(sess1, alice_id, &selector("getMasterRecoveryInfo()")).unwrap();
        assert_eq!(&info0[0..20], &mk1_addr);
        assert_eq!(info0[20], 60);
        assert_eq!(&info0[21..81], &mk1_wrap60);

        // 2. Hot SessionDelegate CANNOT mutate custody (`ERR_PASSKEY_CUSTODY_LOCKED`) or self-call (`ERR_SELF_CALL_FORBIDDEN`)!
        let bad_del = CallEncoder::<96>::new(const { selector("setDelegate(address,bool)") })
            .push_address(&sess2)
            .push_bool(true);
        assert_eq!(
            mock::transact_as(sess1, alice_id, bad_del.as_slice()),
            Err(ERR_PASSKEY_CUSTODY_LOCKED)
        );
        let mut self_exec = Vec::from(&selector("execute(address,bytes)")[..]);
        let mut w_self = [0u8; 32];
        w_self[12..32].copy_from_slice(&alice_id);
        self_exec.extend_from_slice(&w_self);
        let mut off64 = [0u8; 32];
        off64[31] = 64;
        self_exec.extend_from_slice(&off64);
        push_dyn(&mut self_exec, bad_del.as_slice());
        assert_eq!(
            mock::transact_as(sess1, alice_id, &self_exec),
            Err(ERR_SELF_CALL_FORBIDDEN)
        );

        // 3. Add Slot 1 (`D_1`) via `D_0 + M1` (`0` timelock!) + verify `D_0 + D_0` self-replay fails!
        let empty_hash = hps_sdk::crypto::keccak256_host(&[]);
        let d1_hash = hps_sdk::crypto::keccak256_host(&desc1);
        let mut add1_pre = [0u8; 145];
        add1_pre[0..17].copy_from_slice(b"SLX_PASSKEY_ADD_2");
        add1_pre[17..33].copy_from_slice(&chain_id);
        add1_pre[33..53].copy_from_slice(&alice_id);
        add1_pre[53..61].copy_from_slice(&0u64.to_be_bytes());
        add1_pre[61..93].copy_from_slice(&d1_hash);
        add1_pre[93..113].copy_from_slice(&sess2);
        add1_pre[113..145].copy_from_slice(&empty_hash);
        let add1_chal = hps_sdk::crypto::sha256(&add1_pre);
        let (ad0_a1, cj0_a1, sig0_a1) = sign_webauthn(&s_d0, rp_hash, 1, &add1_chal);

        let build_add_dual = |slot1: u64, desc: &[u8], del: [u8; 20], ad1: &[u8], cj1: &[u8], sig1: &[u8], sf: &[u8]| {
            let mut cd = Vec::from(&selector(
                "addPasskeyDual(uint64,bytes,address,bytes,bytes,bytes,bytes,bytes)",
            )[..]);
            let mut hh = Vec::new();
            let mut tt = Vec::new();
            let hsz = 8 * 32usize;
            let mut ws = [0u8; 32];
            ws[24..32].copy_from_slice(&slot1.to_be_bytes());
            hh.extend_from_slice(&ws);
            let mut od = [0u8; 32];
            od[24..32].copy_from_slice(&((hsz + tt.len()) as u64).to_be_bytes());
            hh.extend_from_slice(&od);
            push_dyn(&mut tt, desc);
            let mut wd = [0u8; 32];
            wd[12..32].copy_from_slice(&del);
            hh.extend_from_slice(&wd);
            for b in [&[][..], ad1, cj1, sig1, sf] {
                let mut o = [0u8; 32];
                o[24..32].copy_from_slice(&((hsz + tt.len()) as u64).to_be_bytes());
                hh.extend_from_slice(&o);
                push_dyn(&mut tt, b);
            }
            cd.extend_from_slice(&hh);
            cd.extend_from_slice(&tt);
            cd
        };

        // `D_0 + D_0` same-slot replay MUST fail (`ERR_DUAL_AUTH_REQUIRED`)
        let bad_self_sf = pack_second_pk(0, &ad0_a1, &cj0_a1, &sig0_a1);
        assert_eq!(
            mock::transact_as(
                sess1,
                alice_id,
                &build_add_dual(0, &desc1, sess2, &ad0_a1, &cj0_a1, &sig0_a1, &bad_self_sf),
            ),
            Err(ERR_DUAL_AUTH_REQUIRED)
        );

        // `D_0 + M1` succeeds instantly in 1 block!
        let ok_mk_sf = pack_second_mk(&mk1_priv, &add1_chal);
        let out_s1 = mock::transact_as(
            sess1,
            alice_id,
            &build_add_dual(0, &desc1, sess2, &ad0_a1, &cj0_a1, &sig0_a1, &ok_mk_sf),
        )
        .unwrap();
        assert_eq!(u64::from_be_bytes(out_s1[24..32].try_into().unwrap()), 1);

        // 4. Rotate Master Key `M1 -> M2` via `D_0 + D_1` (`0` timelock, no M1 needed!)
        let wrap2_hash = hps_sdk::crypto::keccak256_host(&mk2_wrap60);
        let mut rot_pre = [0u8; 115];
        rot_pre[0..19].copy_from_slice(b"SLX_MASTER_ROTATE_2");
        rot_pre[19..35].copy_from_slice(&chain_id);
        rot_pre[35..55].copy_from_slice(&alice_id);
        rot_pre[55..63].copy_from_slice(&1u64.to_be_bytes());
        rot_pre[63..83].copy_from_slice(&mk2_addr);
        rot_pre[83..115].copy_from_slice(&wrap2_hash);
        let rot_chal = hps_sdk::crypto::sha256(&rot_pre);
        let (ad0_r, cj0_r, sig0_r) = sign_webauthn(&s_d0, rp_hash, 2, &rot_chal);
        let (ad1_r, cj1_r, sig1_r) = sign_webauthn(&s_d1, rp_hash, 1, &rot_chal);
        let pk1_sf = pack_second_pk(1, &ad1_r, &cj1_r, &sig1_r);

        let mut rot_cd = Vec::from(&selector(
            "rotateMasterKeyDual(uint64,address,bytes,bytes,bytes,bytes,bytes)",
        )[..]);
        let mut rh = Vec::new();
        let mut rt = Vec::new();
        let rsz = 7 * 32usize;
        rh.extend_from_slice(&[0u8; 32]); // slot1 = 0
        let mut w_mk2 = [0u8; 32];
        w_mk2[12..32].copy_from_slice(&mk2_addr);
        rh.extend_from_slice(&w_mk2);
        for b in [&mk2_wrap60[..], &ad0_r[..], &cj0_r[..], &sig0_r[..], &pk1_sf[..]] {
            let mut o = [0u8; 32];
            o[24..32].copy_from_slice(&((rsz + rt.len()) as u64).to_be_bytes());
            rh.extend_from_slice(&o);
            push_dyn(&mut rt, b);
        }
        rot_cd.extend_from_slice(&rh);
        rot_cd.extend_from_slice(&rt);
        mock::transact_as(sess2, alice_id, &rot_cd).unwrap();

        // 5. Add Slot 2 (`D_2`) via `D_0 + D_1`, then remove lost `D_0` (`Slot 0`) via `D_1 + M2`!
        let d2_hash = hps_sdk::crypto::keccak256_host(&desc2);
        let mut add2_pre = [0u8; 145];
        add2_pre[0..17].copy_from_slice(b"SLX_PASSKEY_ADD_2");
        add2_pre[17..33].copy_from_slice(&chain_id);
        add2_pre[33..53].copy_from_slice(&alice_id);
        add2_pre[53..61].copy_from_slice(&2u64.to_be_bytes());
        add2_pre[61..93].copy_from_slice(&d2_hash);
        add2_pre[93..113].copy_from_slice(&sess3);
        add2_pre[113..145].copy_from_slice(&empty_hash);
        let add2_chal = hps_sdk::crypto::sha256(&add2_pre);
        let (ad0_a2, cj0_a2, sig0_a2) = sign_webauthn(&s_d0, rp_hash, 3, &add2_chal);
        let (ad1_a2, cj1_a2, sig1_a2) = sign_webauthn(&s_d1, rp_hash, 2, &add2_chal);
        let pk1_a2 = pack_second_pk(1, &ad1_a2, &cj1_a2, &sig1_a2);
        mock::transact_as(
            sess2,
            alice_id,
            &build_add_dual(0, &desc2, sess3, &ad0_a2, &cj0_a2, &sig0_a2, &pk1_a2),
        )
        .unwrap();

        let mut rem_pre = [0u8; 185];
        rem_pre[0..17].copy_from_slice(b"SLX_PASSKEY_REM_2");
        rem_pre[17..33].copy_from_slice(&chain_id);
        rem_pre[33..53].copy_from_slice(&alice_id);
        rem_pre[53..61].copy_from_slice(&3u64.to_be_bytes());
        rem_pre[61..69].copy_from_slice(&0u64.to_be_bytes()); // targetSlot = 0
        rem_pre[69..89].copy_from_slice(&sess1);
        rem_pre[89..121].copy_from_slice(&empty_hash);
        rem_pre[121..153].copy_from_slice(&[0u8; 32]);
        rem_pre[153..185].copy_from_slice(&empty_hash);
        let rem_chal = hps_sdk::crypto::sha256(&rem_pre);
        let (ad1_rm, cj1_rm, sig1_rm) = sign_webauthn(&s_d1, rp_hash, 3, &rem_chal);
        // Old M1 MUST fail (`-42`), new M2 succeeds!
        let stale_m1_sf = pack_second_mk(&mk1_priv, &rem_chal);
        let build_rem = |sf: &[u8]| {
            let mut cd = Vec::from(&selector(
                "removePasskeyDual(uint64,uint64,address,bytes,bytes32,bytes,bytes,bytes,bytes,bytes)",
            )[..]);
            let mut hh = Vec::new();
            let mut tt = Vec::new();
            let hsz = 10 * 32usize;
            let mut w1 = [0u8; 32];
            w1[31] = 1;
            hh.extend_from_slice(&w1); // slot1 = 1
            hh.extend_from_slice(&[0u8; 32]); // targetSlot = 0
            hh.extend_from_slice(&w_s1);
            let mut o0 = [0u8; 32];
            o0[24..32].copy_from_slice(&((hsz + tt.len()) as u64).to_be_bytes());
            hh.extend_from_slice(&o0);
            push_dyn(&mut tt, &[]);
            hh.extend_from_slice(&[0u8; 32]);
            for b in [&[][..], &ad1_rm[..], &cj1_rm[..], &sig1_rm[..], sf] {
                let mut o = [0u8; 32];
                o[24..32].copy_from_slice(&((hsz + tt.len()) as u64).to_be_bytes());
                hh.extend_from_slice(&o);
                push_dyn(&mut tt, b);
            }
            cd.extend_from_slice(&hh);
            cd.extend_from_slice(&tt);
            cd
        };
        assert_eq!(mock::transact_as(sess2, alice_id, &build_rem(&stale_m1_sf)), Err(-42));
        let ok_m2_sf = pack_second_mk(&mk2_priv, &rem_chal);
        mock::transact_as(sess2, alice_id, &build_rem(&ok_m2_sf)).unwrap();

        // 6. Unauthorized `1-key` emergency attempt with M2 -> vetoed in 1 tap by surviving `D_1`!
        let build_init_emerg = |nonce: u64, timelock: u64| {
            let d_hash = hps_sdk::crypto::keccak256_host(&desc_new);
            let mut pre = [0u8; 122];
            pre[0..18].copy_from_slice(b"SLX_MASTER_EMERG_1");
            pre[18..34].copy_from_slice(&chain_id);
            pre[34..54].copy_from_slice(&alice_id);
            pre[54..62].copy_from_slice(&nonce.to_be_bytes());
            pre[62..94].copy_from_slice(&d_hash);
            pre[94..114].copy_from_slice(&rec_sess);
            pre[114..122].copy_from_slice(&timelock.to_be_bytes());
            let ch = hps_sdk::crypto::sha256(&pre);
            let sig_m = secp_sign_recoverable65(&mk2_priv, &ch).unwrap();
            let mut cd = Vec::from(&selector(
                "initiateMasterEmergencyRecovery(bytes,address,uint64,bytes)",
            )[..]);
            let mut hh = Vec::new();
            let mut tt = Vec::new();
            let hsz = 4 * 32usize;
            let mut od = [0u8; 32];
            od[24..32].copy_from_slice(&((hsz + tt.len()) as u64).to_be_bytes());
            hh.extend_from_slice(&od);
            push_dyn(&mut tt, &desc_new);
            let mut wr = [0u8; 32];
            wr[12..32].copy_from_slice(&rec_sess);
            hh.extend_from_slice(&wr);
            let mut wt = [0u8; 32];
            wt[24..32].copy_from_slice(&timelock.to_be_bytes());
            hh.extend_from_slice(&wt);
            let mut os = [0u8; 32];
            os[24..32].copy_from_slice(&((hsz + tt.len()) as u64).to_be_bytes());
            hh.extend_from_slice(&os);
            push_dyn(&mut tt, &sig_m);
            cd.extend_from_slice(&hh);
            cd.extend_from_slice(&tt);
            cd
        };

        let sid1_out = mock::transact_as(rec_sess, alice_id, &build_init_emerg(4, 20)).unwrap();
        assert_eq!(u64::from_be_bytes(sid1_out[24..32].try_into().unwrap()), 1);

        let mut can_pre = [0u8; 71];
        can_pre[0..19].copy_from_slice(b"SLX_MASTER_CANCEL_1");
        can_pre[19..35].copy_from_slice(&chain_id);
        can_pre[35..55].copy_from_slice(&alice_id);
        can_pre[55..63].copy_from_slice(&5u64.to_be_bytes()); // nonce = 5
        can_pre[63..71].copy_from_slice(&1u64.to_be_bytes()); // sessionId = 1
        let can_chal = hps_sdk::crypto::sha256(&can_pre);
        let (ad_c, cj_c, sig_c) = sign_webauthn(&s_d1, rp_hash, 4, &can_chal);
        let mut can_cd = Vec::from(&selector(
            "cancelMasterEmergencyRecovery(uint64,bytes,bytes,bytes)",
        )[..]);
        let mut chh = Vec::new();
        let mut ctt = Vec::new();
        let mut w1 = [0u8; 32];
        w1[31] = 1;
        chh.extend_from_slice(&w1);
        for b in [&ad_c[..], &cj_c[..], &sig_c[..]] {
            let mut o = [0u8; 32];
            o[24..32].copy_from_slice(&((4 * 32 + ctt.len()) as u64).to_be_bytes());
            chh.extend_from_slice(&o);
            push_dyn(&mut ctt, b);
        }
        can_cd.extend_from_slice(&chh);
        can_cd.extend_from_slice(&ctt);
        mock::transact_as(sess2, alice_id, &can_cd).unwrap();

        mock::set_block_number(200);
        assert_eq!(
            mock::transact_as(rec_sess, alice_id, &selector("finalizeMasterEmergencyRecovery()")),
            Err(-21)
        );

        // 7. Genuine all-devices-lost emergency recovery via M2: timelock enforced, then finalizes & wipes old delegates!
        let sid2_out = mock::transact_as(rec_sess, alice_id, &build_init_emerg(6, 15)).unwrap();
        assert_eq!(u64::from_be_bytes(sid2_out[24..32].try_into().unwrap()), 2);

        mock::set_block_number(214); // 1 block early!
        assert_eq!(
            mock::transact_as(rec_sess, alice_id, &selector("finalizeMasterEmergencyRecovery()")),
            Err(-39)
        );

        mock::set_block_number(215); // unlock_block reached!
        mock::transact_as(rec_sess, alice_id, &selector("finalizeMasterEmergencyRecovery()")).unwrap();

        // Old delegate `sess2` MUST now be unauthorized, while `rec_sess` is authorized!
        let mut exec_cd = Vec::from(&selector("execute(address,bytes)")[..]);
        let mut wt = [0u8; 32];
        wt[12..32].copy_from_slice(&target_hps);
        exec_cd.extend_from_slice(&wt);
        let mut o_sub = [0u8; 32];
        o_sub[31] = 64;
        exec_cd.extend_from_slice(&o_sub);
        push_dyn(&mut exec_cd, &[0xDE, 0xAD, 0xBE, 0xEF]);

        assert!(mock::transact_as(sess2, alice_id, &exec_cd).is_err());
        let ok_exec = mock::transact_as(rec_sess, alice_id, &exec_cd).unwrap();
        assert_eq!(&ok_exec[12..32], &alice_id);
        let cnt_final = mock::transact_as(rec_sess, alice_id, &selector("activePasskeyCount()")).unwrap();
        assert_eq!(u64::from_be_bytes(cnt_final[24..32].try_into().unwrap()), 1);
    }

    #[test]
    fn pending_natural_person_takeover_and_body_corporate_charter_lifecycle() {
        use hps_sdk::governance::ROLE_CEO;
        use hps_sdk::pq::slx_crypto::sovereign::{secp_eoa20_from_priv32, secp_sign_recoverable65};

        mock::reset();
        let mano_id = [0xA1; 20];
        let corp_id = [0xC0; 20];
        let charter_hps = [0xC1; 20];
        let reg_hps = [0xD1; 20];
        let target_hps = [0xE1; 20];
        let node_deployer = [0x11; 20];
        let stranger = [0x99; 20];
        let mano_sess = [0x22; 20];

        let takeover_priv = [0x55u8; 32];
        let takeover_verifier = secp_eoa20_from_priv32(&takeover_priv).unwrap();
        let wrong_priv = [0x66u8; 32];

        mock::register_hps(mano_id, dispatch_calldata);
        mock::register_hps(corp_id, dispatch_calldata);
        mock::register_hps_with_code_hash(target_hps, [0x77; 32], | _cd | {
            ret::write_address(&context::msg_sender());
            0
        });

        // Mock CorporateCharter: starts inactive (storage flag in charter_hps), becomes active when toggled,
        // and grants ROLE_CEO to `mano_id`.
        mock::register_hps_with_code_hash(charter_hps, [0x88; 32], |cd| {
            let sel = [cd[0], cd[1], cd[2], cd[3]];
            if sel == selector("isActive()") {
                ret::write_bool(storage::get_u64(b"active") == 1);
                return 0;
            }
            if sel == selector("activateMock()") {
                storage::set_u64(b"active", 1);
                ret::write_bool(true);
                return 0;
            }
            if sel == selector("hasRole(bytes32,address)") {
                let mut r = [0u8; 32];
                r.copy_from_slice(&cd[4..36]);
                let mut a = [0u8; 20];
                a.copy_from_slice(&cd[48..68]);
                ret::write_bool(r == ROLE_CEO && a == [0xA1; 20]);
                return 0;
            }
            if sel == selector("forwardToCorp(bytes)") {
                if storage::get_u64(b"active") != 1 || context::msg_sender() != [0xA1; 20] {
                    return -21;
                }
                if cd.len() < 68 {
                    return -3;
                }
                let len = u64::from_be_bytes(cd[60..68].try_into().unwrap()) as usize;
                let inner = &cd[68..68 + len];
                match call::call_raw(&[0xC0; 20], inner) {
                    Ok(out) => {
                        ret::write(out);
                        return 0;
                    }
                    Err(e) => return e,
                }
            }
            ret::write_bool(false);
            0
        });

        let encode_abi_dynamic = |sel: [u8; 4], head_words: Vec<[u8; 32]>, tails: Vec<Vec<u8>>| -> Vec<u8> {
            let mut out = Vec::from(&sel[..]);
            let head_bytes = head_words.len() * 32;
            let mut cur_tail_off = head_bytes;
            let mut tail_idx = 0usize;
            for w in &head_words {
                if w == &[0xFF; 32] {
                    let mut ow = [0u8; 32];
                    ow[24..32].copy_from_slice(&(cur_tail_off as u64).to_be_bytes());
                    out.extend_from_slice(&ow);
                    let t_len = tails[tail_idx].len();
                    let pad = (32 - (t_len % 32)) % 32;
                    cur_tail_off += 32 + t_len + pad;
                    tail_idx += 1;
                } else {
                    out.extend_from_slice(w);
                }
            }
            for t in &tails {
                let mut lw = [0u8; 32];
                lw[24..32].copy_from_slice(&(t.len() as u64).to_be_bytes());
                out.extend_from_slice(&lw);
                out.extend_from_slice(t);
                let pad = (32 - (t.len() % 32)) % 32;
                out.resize(out.len() + pad, 0);
            }
            out
        };
        let addr_w = |a: [u8; 20]| -> [u8; 32] {
            let mut w = [0u8; 32];
            w[12..32].copy_from_slice(&a);
            w
        };

        // 1. Node pre-deploys `mano_id` in PENDING_TAKEOVER
        let init_pending_cd = encode_abi_dynamic(
            selector("initializePendingNaturalPerson(string,string,string,address)"),
            vec![[0xFF; 32], [0xFF; 32], [0xFF; 32], addr_w(takeover_verifier)],
            vec![b"mano".to_vec(), b"mano".to_vec(), b"Manogaran Thanabalan".to_vec()],
        );
        mock::transact_as(node_deployer, mano_id, &init_pending_cd).unwrap();

        assert_eq!(
            mock::transact_as(node_deployer, mano_id, &selector("isActive()")).unwrap()[31],
            0
        );
        assert_eq!(
            mock::transact_as(node_deployer, mano_id, &selector("lifecycleState()")).unwrap()[31],
            1
        );
        // Neither node_deployer nor stranger can execute from `mano_id` while PENDING_TAKEOVER!
        let exec_target_cd = encode_exec(target_hps, &[1, 2, 3, 4]);
        assert_eq!(
            mock::transact_as(node_deployer, mano_id, &exec_target_cd),
            Err(ERR_IDENTITY_PENDING_TAKEOVER)
        );
        assert_eq!(
            mock::transact_as(stranger, mano_id, &exec_target_cd),
            Err(ERR_IDENTITY_PENDING_TAKEOVER)
        );

        // 2. Node pre-deploys `corp_id` (`Superlexicon Pte. Ltd.`) owned by `charter_hps` (currently inactive!)
        let secp64 = [0x42u8; 64];
        let ed32 = ED25519_BASEPOINT_BYTES;
        let init_corp_cd = encode_abi_dynamic(
            selector("initializeBodyCorporate(address,address,string,string,string,bytes,bytes32,bytes)"),
            vec![
                addr_w(charter_hps),
                addr_w(reg_hps),
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                ed32,
                [0xFF; 32],
            ],
            vec![
                b"superlexicon".to_vec(),
                b"superlexicon".to_vec(),
                b"Superlexicon Pte. Ltd.".to_vec(),
                secp64.to_vec(),
                Vec::new(),
            ],
        );
        mock::transact_as(node_deployer, corp_id, &init_corp_cd).unwrap();
        assert_eq!(
            mock::transact_as(node_deployer, corp_id, &selector("personType()")).unwrap()[31],
            2
        );
        // While CorporateCharter is unratified (`isActive() == false`), `corp_id` is ALSO inactive!
        assert_eq!(
            mock::transact_as(node_deployer, corp_id, &selector("isActive()")).unwrap()[31],
            0
        );
        assert_eq!(
            mock::transact_as(mano_id, corp_id, &exec_target_cd),
            Err(ERR_IDENTITY_PENDING_TAKEOVER)
        );

        // 3. Stranger attempts takeover of `mano_id` with wrong secret -> REJECTED!
        let build_claim_cd = |priv_k: &[u8; 32]| -> Vec<u8> {
            let mut pre = [0u8; 259];
            pre[0..23].copy_from_slice(b"SLX_NATURAL_TAKEOVER_V1");
            pre[23..39].copy_from_slice(&[0u8; 16]); // mock chain_id = 0
            pre[39..59].copy_from_slice(&mano_id);
            pre[59..79].copy_from_slice(&mano_sess);
            pre[79..111].copy_from_slice(&hps_sdk::crypto::keccak256_host(&secp64));
            pre[111..143].copy_from_slice(&ed32);
            pre[143..175].copy_from_slice(&hps_sdk::crypto::keccak256_host(&[]));
            pre[175..207].copy_from_slice(&hps_sdk::crypto::keccak256_host(&[]));
            pre[207..227].copy_from_slice(&[0u8; 20]);
            pre[227..259].copy_from_slice(&hps_sdk::crypto::keccak256_host(&[]));
            let digest = hps_sdk::crypto::keccak256_host(&pre);
            let sig65 = secp_sign_recoverable65(priv_k, &digest).unwrap();
            encode_abi_dynamic(
                selector("claimNaturalPersonOwnership(address,bytes,bytes32,bytes,bytes,address,bytes,bytes)"),
                vec![
                    addr_w(mano_sess),
                    [0xFF; 32],
                    ed32,
                    [0xFF; 32],
                    [0xFF; 32],
                    [0u8; 32],
                    [0xFF; 32],
                    [0xFF; 32],
                ],
                vec![
                    secp64.to_vec(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    sig65.to_vec(),
                ],
            )
        };

        assert_eq!(
            mock::transact_as(stranger, mano_id, &build_claim_cd(&wrong_priv)),
            Err(ERR_INVALID_TAKEOVER_PROOF)
        );

        // 4. Intended owner (`Manogaran Thanabalan`) claims `mano_id` -> verifier wiped & `isActive() == true`!
        mock::transact_as(mano_sess, mano_id, &build_claim_cd(&takeover_priv)).unwrap();
        assert_eq!(
            mock::transact_as(mano_sess, mano_id, &selector("isActive()")).unwrap()[31],
            1
        );
        assert_eq!(
            mock::transact_as(mano_sess, mano_id, &selector("takeoverVerifier()")).unwrap()[12..32],
            [0u8; 20]
        );
        let res_mano = mock::transact_as(mano_sess, mano_id, &exec_target_cd).unwrap();
        assert_eq!(&res_mano[12..32], &mano_id);

        // 5. Once CorporateCharter is ratified (`activateMock()`), `corp_id` automatically becomes ACTIVE.
        //    Direct calls from `mano_id` or `stranger` to `corp_id` MUST be rejected (`Err(-21)`);
        //    ALL corporate execution MUST route `mano_sess -> mano_id -> charter_hps -> corp_id -> target_hps`!
        mock::transact_as(mano_id, charter_hps, &selector("activateMock()")).unwrap();
        assert_eq!(
            mock::transact_as(mano_sess, corp_id, &selector("isActive()")).unwrap()[31],
            1
        );
        assert_eq!(mock::transact_as(stranger, corp_id, &exec_target_cd), Err(-21));
        assert_eq!(mock::transact_as(mano_id, corp_id, &exec_target_cd), Err(-21));
        let charter_fwd_cd = encode_abi_dynamic(
            selector("forwardToCorp(bytes)"),
            vec![[0xFF; 32]],
            vec![exec_target_cd.clone()],
        );
        let exec_corp_via_charter = encode_exec(charter_hps, &charter_fwd_cd);
        let res_corp = mock::transact_as(mano_sess, mano_id, &exec_corp_via_charter).unwrap();
        assert_eq!(&res_corp[12..32], &corp_id);
        // Even via `charter_hps`, `corp_id` cannot re-enter `charter_hps`!
        let bypass_cd = encode_exec(charter_hps, &[1, 2, 3, 4]);
        let charter_bypass_fwd = encode_abi_dynamic(
            selector("forwardToCorp(bytes)"),
            vec![[0xFF; 32]],
            vec![bypass_cd],
        );
        assert_eq!(
            mock::transact_as(mano_id, charter_hps, &charter_bypass_fwd),
            Err(ERR_CHARTER_BYPASS_FORBIDDEN)
        );
    }

    #[test]
    fn test_initialize_full_and_register_passkey_and_eoa_hfs_to_hfs() {
        fn mock_unique_reg(cd: &[u8]) -> i32 {
            if cd.len() < 4 || cd[0..4] != selector("selfRegisterIdentity(bytes)") {
                return -2;
            }
            let caller = context::msg_sender();
            // Verify caller is already active & nickname readable during synchronous subcall!
            let is_act = call::static_call_raw(&caller, &selector("isActive()")).unwrap();
            if is_act.len() < 32 || is_act[31] != 1 {
                return -60;
            }
            let nick_raw = call::static_call_raw(&caller, &selector("nickname()")).unwrap();
            if nick_raw.len() < 64 {
                return -59;
            }
            let nlen = u64::from_be_bytes([
                nick_raw[56], nick_raw[57], nick_raw[58], nick_raw[59],
                nick_raw[60], nick_raw[61], nick_raw[62], nick_raw[63],
            ]) as usize;
            let nick_bytes = &nick_raw[64..64 + nlen];
            let nhash = hps_sdk::crypto::keccak256_host(nick_bytes);
            if storage::get_address(&nhash).unwrap_or([0u8; 20]) != [0u8; 20] {
                return -57; // ERR_NICKNAME_TAKEN -> triggers full atomic rollback!
            }
            storage::set_address(&nhash, &caller);
            ret::write_bool(true);
            0
        }

        fn mock_faucet(cd: &[u8]) -> i32 {
            if cd.len() < 68 || cd[0..4] != selector("sealIdentity(address,address)") {
                return -2;
            }
            let mut subj = [0u8; 20];
            subj.copy_from_slice(&cd[16..36]);
            let mut auth = [0u8; 20];
            auth.copy_from_slice(&cd[48..68]);
            if subj != context::msg_sender() || auth == [0u8; 20] {
                return -21;
            }
            storage::set_address(&subj, &auth);
            ret::write_bool(true);
            0
        }

        mock::reset();
        let pk_id = [0x91u8; 20];
        let eoa_id = [0x92u8; 20];
        let dup_id = [0x93u8; 20];
        let ureg = [0xA1u8; 20];
        let faucet = [0xA2u8; 20];
        let auth1 = [0xB1u8; 20];
        let auth2 = [0xB2u8; 20];
        let sess = [0xC1u8; 20];
        let eoa_owner = [0xC2u8; 20];
        let mk_addr = [0xD1u8; 20];

        mock::register_hps(pk_id, dispatch_calldata);
        mock::register_hps(eoa_id, dispatch_calldata);
        mock::register_hps(dup_id, dispatch_calldata);
        mock::register_hps(ureg, mock_unique_reg);
        mock::register_hps(faucet, mock_faucet);

        let encode_abi_dynamic =
            |sel: [u8; 4], head_words: Vec<[u8; 32]>, tails: Vec<Vec<u8>>| -> Vec<u8> {
                let mut out = Vec::from(&sel[..]);
                let head_bytes = head_words.len() * 32;
                let mut cur_tail_off = head_bytes;
                let mut tail_idx = 0usize;
                for w in &head_words {
                    if w == &[0xFF; 32] {
                        let mut ow = [0u8; 32];
                        ow[24..32].copy_from_slice(&(cur_tail_off as u64).to_be_bytes());
                        out.extend_from_slice(&ow);
                        let t_len = tails[tail_idx].len();
                        let pad = (32 - (t_len % 32)) % 32;
                        cur_tail_off += 32 + t_len + pad;
                        tail_idx += 1;
                    } else {
                        out.extend_from_slice(w);
                    }
                }
                for t in &tails {
                    let mut lw = [0u8; 32];
                    lw[24..32].copy_from_slice(&(t.len() as u64).to_be_bytes());
                    out.extend_from_slice(&lw);
                    out.extend_from_slice(t);
                    let pad = (32 - (t.len() % 32)) % 32;
                    out.resize(out.len() + pad, 0);
                }
                out
            };

        let rp_hash = hps_sdk::crypto::sha256(b"superlexicon.com");
        let (pk0, _) = hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(
            &[0x19u8; 32],
            b"0",
        )
        .unwrap();
        let mut desc0 = Vec::new();
        desc0.push(64u8);
        desc0.extend_from_slice(&pk0);
        desc0.extend_from_slice(&[0xCCu8; 32]);
        desc0.extend_from_slice(&rp_hash);
        desc0.push(0x05);
        desc0.push(2);
        desc0.push(7);
        desc0.extend_from_slice(b"TouchID");
        desc0.push(60);
        desc0.extend_from_slice(&[0x55u8; 60]);

        let secp64 = [0x42u8; 64];
        let ed32 = ED25519_BASEPOINT_BYTES;
        let kem1600 = [0x7Au8; HYBRID_KEM_EK_LEN];
        let wrap60 = [0xABu8; PRF_WRAPPED_E2EE_LEN];
        let addr_w = |a: [u8; 20]| {
            let mut w = [0u8; 32];
            w[12..32].copy_from_slice(&a);
            w
        };
        let sel_init = selector(
            "initializeFullAndRegister(address,string,string,bytes,bytes32,bytes,string,string,string,bytes,address,bytes,address,bytes,address,address)",
        );

        // 1. Passkey Persona single-call init + PQ KEM + Passkey lock + UniqueRegistry + SandboxFaucet
        let pk_cd = encode_abi_dynamic(
            sel_init,
            vec![
                addr_w(sess),
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                ed32,
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                addr_w(mk_addr),
                [0xFF; 32],
                addr_w(ureg),
                [0xFF; 32],
                addr_w(faucet),
                addr_w(auth1),
            ],
            vec![
                b"mano.pk10".to_vec(),
                b"ManoPK10".to_vec(),
                secp64.to_vec(),
                kem1600.to_vec(),
                b"enc:name".to_vec(),
                Vec::new(),
                Vec::new(),
                desc0.clone(),
                wrap60.to_vec(),
                Vec::new(),
            ],
        );
        mock::transact_as(sess, pk_id, &pk_cd).unwrap();
        assert_eq!(
            mock::transact_as(sess, pk_id, &selector("hybridKemPubKey()")).unwrap(),
            kem1600.to_vec()
        );
        assert_eq!(
            &mock::transact_as(sess, pk_id, &selector("owner()")).unwrap()[12..32],
            &pk_id
        );
        assert_eq!(
            mock::transact_as(sess, pk_id, &selector("activePasskeyCount()")).unwrap()[31],
            1
        );
        let mut is_dev_cd = Vec::from(&selector("isOwnerDevice(address)")[..]);
        is_dev_cd.extend_from_slice(&addr_w(sess));
        assert_eq!(
            mock::transact_as(sess, pk_id, &is_dev_cd).unwrap()[31],
            1
        );

        // 2. EOA Persona single-call init + PQ KEM + UniqueRegistry + SandboxFaucet
        let eoa_cd = encode_abi_dynamic(
            sel_init,
            vec![
                addr_w(eoa_owner),
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                ed32,
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                [0u8; 32],
                [0xFF; 32],
                addr_w(ureg),
                [0xFF; 32],
                addr_w(faucet),
                addr_w(auth2),
            ],
            vec![
                b"eoa.v10".to_vec(),
                b"EoaV10".to_vec(),
                secp64.to_vec(),
                kem1600.to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ],
        );
        mock::transact_as(eoa_owner, eoa_id, &eoa_cd).unwrap();
        assert_eq!(
            &mock::transact_as(eoa_owner, eoa_id, &selector("owner()")).unwrap()[12..32],
            &eoa_owner
        );
        assert_eq!(
            mock::transact_as(eoa_owner, eoa_id, &selector("hybridKemPubKey()")).unwrap(),
            kem1600.to_vec()
        );

        // 3. Duplicate nickname rejection inside `uniqueIdReg` atomically rolls back `dup_id`!
        let dup_cd = encode_abi_dynamic(
            sel_init,
            vec![
                addr_w(sess),
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                ed32,
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                [0xFF; 32],
                addr_w(mk_addr),
                [0xFF; 32],
                addr_w(ureg),
                [0xFF; 32],
                [0u8; 32],
                [0u8; 32],
            ],
            vec![
                b"dup.pk10".to_vec(),
                b"ManoPK10".to_vec(),
                secp64.to_vec(),
                kem1600.to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                desc0,
                wrap60.to_vec(),
                Vec::new(),
            ],
        );
        assert_eq!(mock::transact_as(sess, dup_id, &dup_cd), Err(-57));
        assert_eq!(
            mock::transact_as(sess, dup_id, &selector("isActive()")).unwrap()[31],
            0
        );
    }

    #[test]
    fn test_execute_batch_all_or_nothing_and_set_profile_and_sync() {
        fn mock_bank(cd: &[u8]) -> i32 {
            if cd.len() >= 36 && cd[0..4] == selector("deposit(uint64)") {
                let mut b = [0u8; 8];
                b.copy_from_slice(&cd[28..36]);
                let amt = u64::from_be_bytes(b);
                let cur = storage::get_u64(b"bal");
                storage::set_u64(b"bal", cur + amt);
                ret::write_u64_word(cur + amt);
                return 0;
            }
            if cd.len() >= 4 && cd[0..4] == selector("balance()") {
                ret::write_u64_word(storage::get_u64(b"bal"));
                return 0;
            }
            -2
        }

        fn mock_pledge(cd: &[u8]) -> i32 {
            if cd.len() >= 36 && cd[0..4] == selector("pledge(uint64)") {
                if cd[35] == 0 {
                    return -99; // Simulate SKU sold out -> must roll back mock_bank deposit!
                }
                storage::set_u64(b"pledged", 1);
                ret::write_u64_word(777);
                return 0;
            }
            -2
        }

        fn mock_ureg(cd: &[u8]) -> i32 {
            if cd.len() >= 4 && cd[0..4] == selector("syncMyNickname(bytes)") {
                let caller = context::msg_sender();
                let nick_raw = call::static_call_raw(&caller, &selector("nickname()")).unwrap();
                let nlen = u64::from_be_bytes([
                    nick_raw[56], nick_raw[57], nick_raw[58], nick_raw[59],
                    nick_raw[60], nick_raw[61], nick_raw[62], nick_raw[63],
                ]) as usize;
                let nb = &nick_raw[64..64 + nlen];
                if nb == b"TakenNick" {
                    return -57;
                }
                storage::set(b"last_nick", nb);
                ret::write_bool(true);
                return 0;
            }
            -2
        }

        mock::reset();
        let my_eoa = [0x11u8; 20];
        let my_id = [0x22u8; 20];
        let bank = [0x33u8; 20];
        let pledge = [0x44u8; 20];
        let ureg = [0x55u8; 20];
        mock::register_hps(my_id, dispatch_calldata);
        mock::register_hps(bank, mock_bank);
        mock::register_hps(pledge, mock_pledge);
        mock::register_hps(ureg, mock_ureg);

        let encode_abi_dynamic =
            |sel: [u8; 4], head_words: Vec<[u8; 32]>, tails: Vec<Vec<u8>>| -> Vec<u8> {
                let mut out = Vec::from(&sel[..]);
                let head_bytes = head_words.len() * 32;
                let mut cur_tail_off = head_bytes;
                let mut tail_idx = 0usize;
                for w in &head_words {
                    if w == &[0xFF; 32] {
                        let mut ow = [0u8; 32];
                        ow[24..32].copy_from_slice(&(cur_tail_off as u64).to_be_bytes());
                        out.extend_from_slice(&ow);
                        let t_len = tails[tail_idx].len();
                        let pad = (32 - (t_len % 32)) % 32;
                        cur_tail_off += 32 + t_len + pad;
                        tail_idx += 1;
                    } else {
                        out.extend_from_slice(w);
                    }
                }
                for t in &tails {
                    let mut lw = [0u8; 32];
                    lw[24..32].copy_from_slice(&(t.len() as u64).to_be_bytes());
                    out.extend_from_slice(&lw);
                    out.extend_from_slice(t);
                    let pad = (32 - (t.len() % 32)) % 32;
                    out.resize(out.len() + pad, 0);
                }
                out
            };
        let addr_w = |a: [u8; 20]| {
            let mut w = [0u8; 32];
            w[12..32].copy_from_slice(&a);
            w
        };

        let init_cd = encode_abi_dynamic(
            selector("initializeWithNickname(address,string,string)"),
            vec![addr_w(my_eoa), [0xFF; 32], [0xFF; 32]],
            vec![b"alice.h".to_vec(), b"Alice".to_vec()],
        );
        mock::transact_as(my_eoa, my_id, &init_cd).unwrap();

        let pack_batch = |calls: &[([u8; 20], Vec<u8>)]| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(&(calls.len() as u16).to_be_bytes());
            for (tgt, cd) in calls {
                b.extend_from_slice(tgt);
                b.extend_from_slice(&(cd.len() as u32).to_be_bytes());
                b.extend_from_slice(cd);
            }
            b
        };

        let mut dep_100 = Vec::from(&selector("deposit(uint64)")[..]);
        let mut w100 = [0u8; 32];
        w100[31] = 100;
        dep_100.extend_from_slice(&w100);

        let mut p_fail = Vec::from(&selector("pledge(uint64)")[..]);
        p_fail.extend_from_slice(&[0u8; 32]); // triggers -99

        let fail_batch = pack_batch(&[(bank, dep_100.clone()), (pledge, p_fail)]);
        let exec_fail_cd =
            encode_abi_dynamic(selector("executeBatch(bytes)"), vec![[0xFF; 32]], vec![fail_batch]);
        assert_eq!(mock::transact_as(my_eoa, my_id, &exec_fail_cd), Err(-99));
        // Bank balance MUST remain 0 (100% atomic rollback!)
        assert_eq!(
            mock::transact_as(my_eoa, bank, &selector("balance()")).unwrap()[31],
            0
        );

        // Now succeed when both calls pass!
        let mut p_ok = Vec::from(&selector("pledge(uint64)")[..]);
        let mut w1 = [0u8; 32];
        w1[31] = 1;
        p_ok.extend_from_slice(&w1);
        let ok_batch = pack_batch(&[(bank, dep_100), (pledge, p_ok)]);
        let exec_ok_cd =
            encode_abi_dynamic(selector("executeBatch(bytes)"), vec![[0xFF; 32]], vec![ok_batch]);
        let ret_ok = mock::transact_as(my_eoa, my_id, &exec_ok_cd).unwrap();
        assert_eq!(u64::from_be_bytes(ret_ok[24..32].try_into().unwrap()), 777);
        assert_eq!(
            mock::transact_as(my_eoa, bank, &selector("balance()")).unwrap()[31],
            100
        );

        // Test `setProfileAndSync`: taken nickname rolls back local `Identity.nickname()`!
        let sync_fail_cd = encode_abi_dynamic(
            selector("setProfileAndSync(string,string,string,string,address,bytes)"),
            vec![[0xFF; 32], [0xFF; 32], [0xFF; 32], [0xFF; 32], addr_w(ureg), [0xFF; 32]],
            vec![
                b"TakenNick".to_vec(),
                b"enc:fn".to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ],
        );
        assert_eq!(mock::transact_as(my_eoa, my_id, &sync_fail_cd), Err(-57));
        let cur_nick = mock::transact_as(my_eoa, my_id, &selector("nickname()")).unwrap();
        assert_eq!(&cur_nick[64..69], b"Alice");

        let sync_ok_cd = encode_abi_dynamic(
            selector("setProfileAndSync(string,string,string,string,address,bytes)"),
            vec![[0xFF; 32], [0xFF; 32], [0xFF; 32], [0xFF; 32], addr_w(ureg), [0xFF; 32]],
            vec![
                b"AlicePrime".to_vec(),
                b"enc:fn".to_vec(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ],
        );
        mock::transact_as(my_eoa, my_id, &sync_ok_cd).unwrap();
        let new_nick = mock::transact_as(my_eoa, my_id, &selector("nickname()")).unwrap();
        assert_eq!(&new_nick[64..74], b"AlicePrime");
    }
}
