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
use hps_sdk::bulletproofs::{
    scalar_from_hash_nonzero, scalar_from_u64, scalar_is_canonical, scalar_neg, BP_H_BLIND_BYTES,
};
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::vrf::{
    ec_elgamal_lincomb, ED25519_BASEPOINT_BYTES, IDENTITY_POINT_BYTES, SCALAR_ONE_BYTES,
};
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};
#[cfg(test)]
use hps_sdk::keccak::keccak256;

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
const OWNER_DEVICE_UPDATED: [u8; 32] =
    event_topic("OwnerDeviceUpdated(address,uint64)");
const GUARDIAN_SLOT_ADDED: [u8; 32] =
    event_topic("GuardianSlotAdded(uint64,address,uint64)");
const GUARDIAN_SLOT_ALLOCATED: [u8; 32] =
    event_topic("GuardianSlotAllocated(uint64,address,uint64)");
const SHAMIR_CONFIGURED: [u8; 32] =
    event_topic("ShamirRecoveryConfigured(uint64,uint64,uint64)");
const RECOVERY_INITIATED: [u8; 32] =
    event_topic("RecoveryInitiated(uint64,address,bytes32)");
const RECOVERY_SHARE_SUBMITTED: [u8; 32] =
    event_topic("RecoveryShareSubmitted(uint64,uint64,uint64)");
const RECOVERY_CANCELLED: [u8; 32] =
    event_topic("RecoveryCancelled(uint64,address)");
const RECOVERY_FINALIZED: [u8; 32] =
    event_topic("RecoveryFinalized(uint64,address,uint64)");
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

pub const DEV_STATUS_ACTIVE: u8 = 1;
pub const DEV_STATUS_REVOKED: u8 = 2;

pub const SLOT_STATUS_ACTIVE: u8 = 1;
pub const SLOT_STATUS_SEALED_FULL: u8 = 2;
pub const SLOT_STATUS_RETIRED: u8 = 3;

pub const SHARE_KIND_GUARDIAN_SLOT: u8 = 1;
pub const SHARE_KIND_DIRECT_EOA: u8 = 2;
pub const SHARE_KIND_SELF_PASSPHRASE: u8 = 3;

pub const REC_STATUS_NONE: u8 = 0;
pub const REC_STATUS_COLLECTING: u8 = 1;
pub const REC_STATUS_TIMELOCKED: u8 = 2;
pub const REC_STATUS_FINALIZED: u8 = 3;
pub const REC_STATUS_CANCELLED: u8 = 4;

pub const IDENTITY_ABI_VERSION: u64 = 8;
const MAX_PROFILE_FIELD_LEN: usize = 1024;
const MAX_HFS_LABEL_LEN: usize = 64;
const FIXED_HFS_REC_HDR: usize = 83; // [status:1][addr:20][type_id:32][blk:8][actor:20][lbl_len:2]
const MAX_HFS_REC_BYTES: usize = FIXED_HFS_REC_HDR + MAX_HFS_LABEL_LEN;
const MAX_HFS_SLICE_LIMIT: u64 = 64;
const HFS_SLICE_OUT_CAP: usize = 16 + (MAX_HFS_SLICE_LIMIT as usize) * (8 + MAX_HFS_REC_BYTES);
const MAX_TOTAL_HFS_ENTRIES: u64 = 512;
const MAX_BATCH_ENTRIES: usize = 32;

const MAX_OWNER_DEVICES: usize = 16;
const MAX_DEV_LABEL_LEN: usize = 32;
const MAX_WRAPPED_SEED_LEN: usize = 192;
const HYBRID_KEM_EK_LEN: usize = 1600; // ML-KEM-1024 (1568B) || X25519 (32B)
const MAX_GUARDIAN_SLOTS: usize = 32;
const MAX_SHAMIR_SHARES: usize = 8;
const MAX_SHAMIR_THRESHOLD: usize = 6;
const MAX_SHARE_ENV_LEN: usize = 320;
const BLINDED_SHARE_PROOF_LEN: usize = 416; // 13 * 32B
pub const ERR_PQ_CUSTODY_LOCKED: i32 = -42;
pub const ERR_PQ_SIG_INVALID: i32 = -43;
pub const ERR_PASSKEY_CUSTODY_LOCKED: i32 = -44;
pub const ERR_SELF_CALL_FORBIDDEN: i32 = -45;
pub const ERR_DUAL_AUTH_REQUIRED: i32 = -46;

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
const KEY_PQ_ROOT_HASH: &[u8] = b"id:pq:root";
const KEY_PQ_NONCE: &[u8] = b"id:pq:nonce";
const KEY_DEV_COUNT: &[u8] = b"id:dev:cnt";
const KEY_GK_COUNT: &[u8] = b"id:gk:cnt";
const KEY_REC_CFG: &[u8] = b"id:rec:cfg";
const KEY_REC_SESS: &[u8] = b"id:rec:sess";
const KEY_PASSKEY_NONCE: &[u8] = b"id:pk:nonce";
const KEY_PASSKEY_ADMIN_ACTIVE: &[u8] = b"id:pk:adm";
const KEY_PASSKEY_REPLAY_RING: &[u8] = b"id:pk:rpl";
const KEY_MASTER_ADDR: &[u8] = b"id:mk:addr";
const KEY_MASTER_WRAPPED_E2EE: &[u8] = b"id:mk:wrap";
const KEY_MASTER_EMERG: &[u8] = b"id:mk:emg";
const KEY_DELEGATE_EPOCH: &[u8] = b"id:del:ep";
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
    "setContactDetails(string,string,string)"                                         => handle_set_contact_details,
    "setFullName(string)"                                                             => handle_set_full_name,
    "setBillingAddress(string)"                                                       => handle_set_billing_address,
    "setShippingAddress(string)"                                                      => handle_set_shipping_address,
    "setDelegate(address,bool)"                                                       => handle_set_delegate,
    "transferOwnership(address)"                                                      => handle_transfer_ownership,
    "transferOwnershipWithKeys(address,bytes,bytes32)"                                => handle_transfer_ownership_with_keys,
    "execute(address,bytes)"                                                          => handle_execute,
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
    "pqRootHash()"                                                                    => handle_pq_root_hash,
    "pqNonce()"                                                                       => handle_pq_nonce,
    "bindPqRoot(bytes32)"                                                             => handle_bind_pq_root,
    "rotateCustodyPq(address,bytes32,bytes,bytes,bytes)"                              => handle_rotate_custody_pq,
    "initializeWithKeysAndSeed(address,string,string,bytes,bytes32,bytes,bytes)"      => handle_initialize_with_keys_and_seed,
    "addOwnerDevice(address,bytes,string,bytes)"                                      => handle_add_owner_device,
    "updateDeviceWrappedSeed(address,bytes,bytes)"                                    => handle_update_device_wrapped_seed,
    "removeOwnerDevice(address,bytes,bytes32,bytes)"                                  => handle_remove_owner_device,
    "isOwnerDevice(address)"                                                          => handle_is_owner_device,
    "getOwnerDevices()"                                                               => handle_get_owner_devices,
    "addGuardianKeySlot(address,bytes32,bytes,uint64,string)"                         => handle_add_guardian_key_slot,
    "retireGuardianKeySlot(uint64)"                                                   => handle_retire_guardian_key_slot,
    "allocateGuardianSlot(address)"                                                   => handle_allocate_guardian_slot,
    "previewAvailableGuardianSlot(address)"                                           => handle_preview_available_guardian_slot,
    "getGuardianKeychain()"                                                           => handle_get_guardian_keychain,
    "configureShamirRecovery(uint64,uint64,bytes,bytes)"                              => handle_configure_shamir_recovery,
    "initiateRecovery(address,bytes,bytes32,string)"                                  => handle_initiate_recovery,
    "submitRecoveryShare(uint64,uint64,bytes)"                                        => handle_submit_recovery_share,
    "cancelRecovery()"                                                                => handle_cancel_recovery,
    "finalizeRecovery(uint64,bool,bytes)"                                             => handle_finalize_recovery,
    "getRecoveryState()"                                                              => handle_get_recovery_state,
    "initializeWithPasskey(address,string,string,bytes,bytes32,string,string,string,bytes)" => handle_initialize_with_passkey,
    "enrollFirstPasskey(bytes)"                                                       => handle_enroll_first_passkey,
    "announcePasskeyPairing(bytes,bytes)"                                             => handle_announce_passkey_pairing,
    "addPasskeyWithAssertion(uint64,bytes,address,bytes,bytes,bytes,bytes)"           => handle_add_passkey_with_assertion,
    "sealPasskeyPrfBackup(uint64,bytes,bytes,bytes,bytes)"                            => handle_seal_passkey_prf_backup,
    "authorizeSessionWithPasskey(uint64,address,bool,uint64,bytes,bytes,bytes)"       => handle_authorize_session_with_passkey,
    "removePasskeyWithAssertion(uint64,uint64,address,bytes,bytes32,bytes,bytes,bytes,bytes)" => handle_remove_passkey_with_assertion,
    "updatePasskeyMetadata(uint64,uint64,string)"                                     => handle_update_passkey_metadata,
    "executeWithPasskey(address,bytes,bytes,bytes,bytes)"                             => handle_execute_with_passkey,
    "executeWithPasskeySlot(uint64,address,bytes,bytes,bytes,bytes)"                  => handle_execute_with_passkey_slot,
    "verifyPasskeyAssertion(uint64,bytes32,bytes,bytes,bytes)"                        => handle_verify_passkey_assertion,
    "getPasskeys()"                                                                   => handle_get_passkeys,
    "activePasskeyCount()"                                                            => handle_active_passkey_count,
    "passkeyPubKey()"                                                                 => handle_passkey_pubkey,
    "passkeyNonce()"                                                                  => handle_passkey_nonce,
    "initializeWithPasskeyAndMaster(address,string,string,bytes,bytes32,string,string,string,bytes,address,bytes)" => handle_initialize_with_passkey_and_master,
    "enrollFirstPasskeyWithMaster(bytes,address,bytes)"                               => handle_enroll_first_passkey_with_master,
    "setInitialMasterKey(address,bytes,uint64,bytes,bytes,bytes)"                     => handle_set_initial_master_key,
    "addPasskeyDual(uint64,bytes,address,bytes,bytes,bytes,bytes,bytes)"              => handle_add_passkey_dual,
    "removePasskeyDual(uint64,uint64,address,bytes,bytes32,bytes,bytes,bytes,bytes,bytes)" => handle_remove_passkey_dual,
    "rotateMasterKeyDual(uint64,address,bytes,bytes,bytes,bytes,bytes)"               => handle_rotate_master_key_dual,
    "initiateMasterEmergencyRecovery(bytes,address,uint64,bytes)"                     => handle_initiate_master_emergency_recovery,
    "cancelMasterEmergencyRecovery(uint64,bytes,bytes,bytes)"                         => handle_cancel_master_emergency_recovery,
    "finalizeMasterEmergencyRecovery()"                                               => handle_finalize_master_emergency_recovery,
    "getMasterRecoveryInfo()"                                                         => handle_get_master_recovery_info,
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

fn dev_status_key(actor: &[u8; 20]) -> KeyBuilder<36> {
    KeyBuilder::<36>::new().push(b"id:dev:st:").push(actor)
}

fn dev_idx_key(actor: &[u8; 20]) -> KeyBuilder<36> {
    KeyBuilder::<36>::new().push(b"id:dev:ix:").push(actor)
}

fn dev_item_key(idx: usize) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"id:dev:it:")
        .push_u64_be(idx as u64)
}

fn is_legacy_owner_eoa(actor: &[u8; 20]) -> bool {
    if storage::get_u64(KEY_INIT) != 1 || *actor == [0u8; 20] {
        return false;
    }
    let st_k = dev_status_key(actor);
    let dev_st = storage::get_u64(st_k.as_slice()) as u8;
    if dev_st == DEV_STATUS_ACTIVE {
        return true;
    }
    if dev_st == DEV_STATUS_REVOKED {
        return false;
    }
    storage::get_address(KEY_OWNER) == Some(*actor)
}

fn is_owner_eoa(actor: &[u8; 20]) -> bool {
    if storage::get_u64(KEY_INIT) != 1 || *actor == [0u8; 20] {
        return false;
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
    if is_owner_eoa(actor) {
        Ok(())
    } else if count_active_passkeys() > 0 {
        Err(ERR_PASSKEY_CUSTODY_LOCKED)
    } else {
        Err(-21)
    }
}

fn is_actor_authorized(actor: &[u8; 20]) -> bool {
    if storage::get_u64(KEY_INIT) != 1 {
        return false;
    }
    if is_owner_eoa(actor) {
        return true;
    }
    let dk = delegate_key(actor);
    storage::get_u64(dk.as_slice()) == 1
}

fn require_authorized() -> Result<(), i32> {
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
    let _ = upsert_owner_device_internal(&owner, &[0u8; 64], b"Primary Device", &[]);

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
    let _ = upsert_owner_device_internal(&owner, &[0u8; 64], b"Primary Device", &[]);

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
    let _ = upsert_owner_device_internal(&owner, secp_pub64, b"Primary Device", &[]);

    events::emit(&[IDENTITY_INITIALIZED, addr_topic(&owner)], handle_str);
    events::emit(&[NICKNAME_UPDATED, addr_topic(&owner)], nick_str);
    Ok(())
}

fn handle_initialize_with_keys_and_seed(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(-21);
    }
    let owner = args.address(0).ok_or(-3)?;
    let handle_str = args.dynamic_bytes(1).ok_or(-3)?;
    let nick_str = args.dynamic_bytes(2).ok_or(-3)?;
    let id_secp_pub64 = args.dynamic_bytes(3).ok_or(-3)?;
    let id_ed_pub32 = args.bytes32(4).ok_or(-3)?;
    let dev_secp_pub64 = args.dynamic_bytes(5).ok_or(-3)?;
    let wrapped_seed = args.dynamic_bytes(6).ok_or(-3)?;
    if owner == [0u8; 20]
        || handle_str.is_empty()
        || handle_str.len() > 64
        || nick_str.is_empty()
        || nick_str.len() > 32
        || (!dev_secp_pub64.is_empty() && dev_secp_pub64.len() != 64)
        || wrapped_seed.len() > MAX_WRAPPED_SEED_LEN
    {
        return Err(-23);
    }
    store_validated_encryption_keys(&owner, id_secp_pub64, &id_ed_pub32)?;

    storage::set_address(KEY_OWNER, &owner);
    storage::set(KEY_HANDLE, handle_str);
    storage::set(KEY_NICKNAME, nick_str);
    storage::set_u64(KEY_INIT, 1);
    let eff_dev_pk = if dev_secp_pub64.len() == 64 {
        dev_secp_pub64
    } else {
        id_secp_pub64
    };
    upsert_owner_device_internal(&owner, eff_dev_pk, b"Primary Device", wrapped_seed)?;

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
    let _ = upsert_owner_device_internal(&owner, secp_pub64, b"Primary Device", &[]);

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

fn has_pq_custody_lock() -> bool {
    storage::get_bytes32(KEY_PQ_ROOT_HASH)
        .map(|h| h != [0u8; 32])
        .unwrap_or(false)
}

fn handle_transfer_ownership(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;
    if has_pq_custody_lock() {
        return Err(ERR_PQ_CUSTODY_LOCKED);
    }

    let new_owner = args.address(0).ok_or(-3)?;
    if new_owner == [0u8; 20] {
        return Err(-23);
    }
    revoke_all_owner_devices_internal();
    storage::set_address(KEY_OWNER, &new_owner);
    let _ = upsert_owner_device_internal(&new_owner, &[0u8; 64], b"Primary Device", &[]);
    // Clear previous owner's encryption keys unless explicitly rotated via `transferOwnershipWithKeys`.
    storage::set(KEY_SECP_PUB64, &[0u8; 64]);
    storage::set(KEY_ED_PUB32, &[0u8; 32]);
    storage::set(KEY_HYBRID_KEM_EK, &[]);
    ret::write_bool(true);
    Ok(())
}

fn handle_transfer_ownership_with_keys(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;
    if has_pq_custody_lock() {
        return Err(ERR_PQ_CUSTODY_LOCKED);
    }

    let new_owner = args.address(0).ok_or(-3)?;
    let secp_pub64 = args.dynamic_bytes(1).ok_or(-3)?;
    let ed_pub32 = args.bytes32(2).ok_or(-3)?;
    if new_owner == [0u8; 20] {
        return Err(-23);
    }
    store_validated_encryption_keys(&new_owner, secp_pub64, &ed_pub32)?;
    revoke_all_owner_devices_internal();
    storage::set_address(KEY_OWNER, &new_owner);
    let _ = upsert_owner_device_internal(&new_owner, secp_pub64, b"Primary Device", &[]);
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

fn handle_pq_root_hash(_args: &CalldataReader) -> Result<(), i32> {
    let r = storage::get_bytes32(KEY_PQ_ROOT_HASH).unwrap_or([0u8; 32]);
    ret::write(&r);
    Ok(())
}

fn handle_pq_nonce(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_PQ_NONCE));
    Ok(())
}

fn handle_bind_pq_root(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;
    if has_pq_custody_lock() {
        return Err(ERR_PQ_CUSTODY_LOCKED);
    }
    let root = args.bytes32(0).ok_or(-3)?;
    if root == [0u8; 32] {
        return Err(-23);
    }
    storage::set(KEY_PQ_ROOT_HASH, &root);
    ret::write_bool(true);
    Ok(())
}

fn handle_rotate_custody_pq(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let new_owner = args.address(0).ok_or(-3)?;
    let next_pq_root = args.bytes32(1).ok_or(-3)?;
    let hybrid_kem_ek = args.dynamic_bytes(2).ok_or(-3)?;
    let slh_pk = args.dynamic_bytes(3).ok_or(-3)?;
    let slh_sig = args.dynamic_bytes(4).ok_or(-3)?;

    if new_owner == [0u8; 20]
        || slh_pk.len() != hps_sdk::pq::SLH_DSA_PK_BYTES
        || slh_sig.len() != hps_sdk::pq::SLH_DSA_SIG_BYTES
        || (!hybrid_kem_ek.is_empty() && hybrid_kem_ek.len() != HYBRID_KEM_EK_LEN)
    {
        return Err(-23);
    }

    let bound_root = storage::get_bytes32(KEY_PQ_ROOT_HASH).unwrap_or([0u8; 32]);
    let mut pk32 = [0u8; 32];
    pk32.copy_from_slice(slh_pk);
    let presented_root = hps_sdk::pq::pq_root_hash_from_slh_pk(&pk32);
    if bound_root != [0u8; 32] {
        if presented_root != bound_root {
            return Err(ERR_PQ_SIG_INVALID);
        }
    } else {
        // First-time bind if no PQ root was previously pinned requires active owner caller
        let caller = context::msg_sender();
        check_owner(&caller)?;
    }

    let pq_nonce = storage::get_u64(KEY_PQ_NONCE);
    let chain_uuid = context::chain_id();
    let self_addr = context::self_address();
    let kem_hash = hps_sdk::pq::blake3_domain(b"SLX_ID_KEM_EK_HASH_V1", hybrid_kem_ek);

    let mut pre = [0u8; 16 + 20 + 8 + 20 + 32 + 32];
    pre[0..16].copy_from_slice(&chain_uuid);
    pre[16..36].copy_from_slice(&self_addr);
    pre[36..44].copy_from_slice(&pq_nonce.to_le_bytes());
    pre[44..64].copy_from_slice(&new_owner);
    pre[64..96].copy_from_slice(&next_pq_root);
    pre[96..128].copy_from_slice(&kem_hash);

    let msg_digest = hps_sdk::pq::blake3_domain(b"SLX_IDENTITY_PQ_CUSTODY_V1", &pre);
    if !hps_sdk::pq::verify_pq_signature(
        hps_sdk::pq::PQ_ALG_SLH_DSA_SHAKE_128S,
        slh_pk,
        &msg_digest,
        slh_sig,
    ) {
        return Err(ERR_PQ_SIG_INVALID);
    }

    storage::set_u64(KEY_PQ_NONCE, pq_nonce.saturating_add(1));
    revoke_all_passkeys_internal();
    revoke_all_owner_devices_internal();
    storage::set_address(KEY_OWNER, &new_owner);
    let _ = upsert_owner_device_internal(&new_owner, &[0u8; 64], b"PQ Primary Device", &[]);
    let eff_next_root = if next_pq_root != [0u8; 32] {
        next_pq_root
    } else {
        presented_root
    };
    storage::set(KEY_PQ_ROOT_HASH, &eff_next_root);
    if hybrid_kem_ek.len() == HYBRID_KEM_EK_LEN {
        storage::set(KEY_HYBRID_KEM_EK, hybrid_kem_ek);
    }
    ret::write_bool(true);
    Ok(())
}

// ============================================================================
// Multi-Device Owner Ring (`Identity` v4)
// ============================================================================
//
// Per-slot storage (`id:dev:it:<idx>`):
//   [status:1][eoa:20][added_blk:8 BE][secp_pub64:64][lbl_len:1][lbl:..32][wrap_len:2 BE][wrap:..192]
const FIXED_DEV_HDR: usize = 1 + 20 + 8 + 64 + 1; // 94B
const MAX_DEV_REC_LEN: usize = FIXED_DEV_HDR + MAX_DEV_LABEL_LEN + 2 + MAX_WRAPPED_SEED_LEN;

struct OwnerDeviceRec {
    status: u8,
    eoa: [u8; 20],
    added_block: u64,
    secp_pub64: [u8; 64],
    label_len: u8,
    label: [u8; MAX_DEV_LABEL_LEN],
    wrap_len: u16,
    wrapped_seed: [u8; MAX_WRAPPED_SEED_LEN],
}

impl OwnerDeviceRec {
    fn save(&self, idx: usize) {
        let ll = (self.label_len as usize).min(MAX_DEV_LABEL_LEN);
        let wl = (self.wrap_len as usize).min(MAX_WRAPPED_SEED_LEN);
        let mut buf = [0u8; MAX_DEV_REC_LEN];
        buf[0] = self.status;
        buf[1..21].copy_from_slice(&self.eoa);
        buf[21..29].copy_from_slice(&self.added_block.to_be_bytes());
        buf[29..93].copy_from_slice(&self.secp_pub64);
        buf[93] = ll as u8;
        buf[94..94 + ll].copy_from_slice(&self.label[..ll]);
        let w_off = 94 + ll;
        buf[w_off..w_off + 2].copy_from_slice(&(wl as u16).to_be_bytes());
        buf[w_off + 2..w_off + 2 + wl].copy_from_slice(&self.wrapped_seed[..wl]);
        let k = dev_item_key(idx);
        storage::set(k.as_slice(), &buf[..w_off + 2 + wl]);
        let sk = dev_status_key(&self.eoa);
        storage::set_u64(sk.as_slice(), self.status as u64);
        let ik = dev_idx_key(&self.eoa);
        storage::set_u64(ik.as_slice(), (idx + 1) as u64);
    }

    fn load(idx: usize) -> Option<Self> {
        let k = dev_item_key(idx);
        let mut buf = [0u8; MAX_DEV_REC_LEN];
        let n = storage::get_into(k.as_slice(), &mut buf)?;
        if n < FIXED_DEV_HDR + 2 {
            return None;
        }
        let status = buf[0];
        let mut eoa = [0u8; 20];
        eoa.copy_from_slice(&buf[1..21]);
        let added_block = u64::from_be_bytes([
            buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27], buf[28],
        ]);
        let mut secp_pub64 = [0u8; 64];
        secp_pub64.copy_from_slice(&buf[29..93]);
        let ll = (buf[93] as usize).min(MAX_DEV_LABEL_LEN);
        if n < 94 + ll + 2 {
            return None;
        }
        let mut label = [0u8; MAX_DEV_LABEL_LEN];
        label[..ll].copy_from_slice(&buf[94..94 + ll]);
        let w_off = 94 + ll;
        let wl = (u16::from_be_bytes([buf[w_off], buf[w_off + 1]]) as usize)
            .min(MAX_WRAPPED_SEED_LEN)
            .min(n.saturating_sub(w_off + 2));
        let mut wrapped_seed = [0u8; MAX_WRAPPED_SEED_LEN];
        wrapped_seed[..wl].copy_from_slice(&buf[w_off + 2..w_off + 2 + wl]);
        Some(Self {
            status,
            eoa,
            added_block,
            secp_pub64,
            label_len: ll as u8,
            label,
            wrap_len: wl as u16,
            wrapped_seed,
        })
    }
}

fn ensure_primary_owner_in_ring() {
    if storage::get_u64(KEY_DEV_COUNT) > 0 {
        return;
    }
    if let Some(primary) = storage::get_address(KEY_OWNER) {
        if primary != [0u8; 20] {
            let mut secp = [0u8; 64];
            let _ = storage::get_into(KEY_SECP_PUB64, &mut secp);
            let _ = upsert_owner_device_internal(&primary, &secp, b"Primary Device", &[]);
        }
    }
}

fn upsert_owner_device_internal(
    device_eoa: &[u8; 20],
    device_secp64: &[u8],
    label: &[u8],
    wrapped_seed: &[u8],
) -> Result<usize, i32> {
    if *device_eoa == [0u8; 20]
        || (!device_secp64.is_empty() && device_secp64.len() != 64)
        || label.len() > MAX_DEV_LABEL_LEN
        || wrapped_seed.len() > MAX_WRAPPED_SEED_LEN
    {
        return Err(-23);
    }

    let ik = dev_idx_key(device_eoa);
    let existing_plus_one = storage::get_u64(ik.as_slice()) as usize;
    let cnt = storage::get_u64(KEY_DEV_COUNT) as usize;

    let mut secp = [0u8; 64];
    if device_secp64.len() == 64 {
        secp.copy_from_slice(device_secp64);
    }

    let slot_idx = if existing_plus_one > 0 && existing_plus_one - 1 < cnt {
        let idx = existing_plus_one - 1;
        if secp == [0u8; 64] {
            if let Some(prev) = OwnerDeviceRec::load(idx) {
                secp = prev.secp_pub64;
            }
        }
        idx
    } else if cnt < MAX_OWNER_DEVICES {
        storage::set_u64(KEY_DEV_COUNT, (cnt + 1) as u64);
        cnt
    } else {
        // Reuse first REVOKED slot if ring reached `MAX_OWNER_DEVICES`
        let mut reusable: Option<usize> = None;
        let mut i = 0usize;
        while i < cnt {
            if let Some(r) = OwnerDeviceRec::load(i) {
                if r.status != DEV_STATUS_ACTIVE {
                    reusable = Some(i);
                    break;
                }
            }
            i += 1;
        }
        reusable.ok_or(-32)? // ring full of active devices
    };

    let eff_lbl = if label.is_empty() {
        b"Device".as_slice()
    } else {
        label
    };
    let mut lbl_arr = [0u8; MAX_DEV_LABEL_LEN];
    lbl_arr[..eff_lbl.len()].copy_from_slice(eff_lbl);
    // CNSA 2.0 / HNDL Defense (`Identity` v6): NEVER persist classical ECIES-wrapped master seeds
    // on public chain state (`wrap_len` is strictly `0`).
    let _ = wrapped_seed;
    let wrap_arr = [0u8; MAX_WRAPPED_SEED_LEN];

    let rec = OwnerDeviceRec {
        status: DEV_STATUS_ACTIVE,
        eoa: *device_eoa,
        added_block: context::block_number(),
        secp_pub64: secp,
        label_len: eff_lbl.len() as u8,
        label: lbl_arr,
        wrap_len: 0,
        wrapped_seed: wrap_arr,
    };
    rec.save(slot_idx);
    Ok(slot_idx)
}

fn revoke_all_owner_devices_internal() {
    ensure_primary_owner_in_ring();
    let cnt = storage::get_u64(KEY_DEV_COUNT) as usize;
    let mut i = 0usize;
    while i < cnt {
        if let Some(mut r) = OwnerDeviceRec::load(i) {
            if r.status == DEV_STATUS_ACTIVE {
                r.status = DEV_STATUS_REVOKED;
                r.wrap_len = 0;
                r.wrapped_seed = [0u8; MAX_WRAPPED_SEED_LEN];
                r.save(i);
            }
        }
        i += 1;
    }
}

fn count_active_owner_devices() -> usize {
    ensure_primary_owner_in_ring();
    let cnt = storage::get_u64(KEY_DEV_COUNT) as usize;
    let mut active = 0usize;
    let mut i = 0usize;
    while i < cnt {
        if let Some(r) = OwnerDeviceRec::load(i) {
            if r.status == DEV_STATUS_ACTIVE {
                active += 1;
            }
        }
        i += 1;
    }
    active
}

fn handle_add_owner_device(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;
    ensure_primary_owner_in_ring();

    let dev_eoa = args.address(0).ok_or(-3)?;
    let dev_secp64 = args.dynamic_bytes(1).ok_or(-3)?;
    let label = args.dynamic_bytes(2).ok_or(-3)?;
    let wrapped_seed = args.dynamic_bytes(3).ok_or(-3)?;

    let idx = upsert_owner_device_internal(&dev_eoa, dev_secp64, label, wrapped_seed)?;
    events::emit(
        &[OWNER_DEVICE_UPDATED, addr_topic(&dev_eoa)],
        &(DEV_STATUS_ACTIVE as u64).to_be_bytes(),
    );
    ret::write_u64_word(idx as u64);
    Ok(())
}

fn handle_update_device_wrapped_seed(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;
    ensure_primary_owner_in_ring();

    let dev_eoa = args.address(0).ok_or(-3)?;
    let dev_secp64 = args.dynamic_bytes(1).ok_or(-3)?;
    let wrapped_seed = args.dynamic_bytes(2).ok_or(-3)?;
    if !is_owner_eoa(&dev_eoa)
        || (!dev_secp64.is_empty() && dev_secp64.len() != 64)
        || wrapped_seed.len() > MAX_WRAPPED_SEED_LEN
    {
        return Err(-23);
    }
    let ik = dev_idx_key(&dev_eoa);
    let idx_plus_one = storage::get_u64(ik.as_slice()) as usize;
    if idx_plus_one == 0 {
        return Err(-23);
    }
    let mut rec = OwnerDeviceRec::load(idx_plus_one - 1).ok_or(-23)?;
    if dev_secp64.len() == 64 {
        rec.secp_pub64.copy_from_slice(dev_secp64);
    }
    let _ = wrapped_seed;
    rec.wrap_len = 0;
    rec.wrapped_seed = [0u8; MAX_WRAPPED_SEED_LEN];
    rec.save(idx_plus_one - 1);
    ret::write_bool(true);
    Ok(())
}

fn handle_remove_owner_device(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;
    ensure_primary_owner_in_ring();

    let target_eoa = args.address(0).ok_or(-3)?;
    let new_id_secp64 = args.dynamic_bytes(1).ok_or(-3)?;
    let new_id_ed32 = args.bytes32(2).ok_or(-3)?;
    let rewrapped_packed = args.dynamic_bytes(3).ok_or(-3)?;

    if !is_owner_eoa(&target_eoa) {
        return Err(-23);
    }
    if count_active_owner_devices() <= 1 {
        return Err(-33); // Cannot remove the last active owner device!
    }

    let ik = dev_idx_key(&target_eoa);
    let idx_plus_one = storage::get_u64(ik.as_slice()) as usize;
    if idx_plus_one == 0 {
        return Err(-23);
    }
    let mut rec = OwnerDeviceRec::load(idx_plus_one - 1).ok_or(-23)?;
    rec.status = DEV_STATUS_REVOKED;
    rec.wrap_len = 0;
    rec.wrapped_seed = [0u8; MAX_WRAPPED_SEED_LEN];
    rec.save(idx_plus_one - 1);

    // If primary `KEY_OWNER` was revoked, promote the first surviving ACTIVE device to `KEY_OWNER`
    if storage::get_address(KEY_OWNER) == Some(target_eoa) {
        let cnt = storage::get_u64(KEY_DEV_COUNT) as usize;
        let mut i = 0usize;
        while i < cnt {
            if let Some(r) = OwnerDeviceRec::load(i) {
                if r.status == DEV_STATUS_ACTIVE {
                    storage::set_address(KEY_OWNER, &r.eoa);
                    break;
                }
            }
            i += 1;
        }
    }

    // Optional atomic canonical encryption key rotation & surviving-device re-wrap
    if !new_id_secp64.is_empty() {
        let cur_owner = storage::get_address(KEY_OWNER).unwrap_or(caller);
        store_validated_encryption_keys(&cur_owner, new_id_secp64, &new_id_ed32)?;
        if rewrapped_packed.len() >= 2 {
            let r_cnt = u16::from_be_bytes([rewrapped_packed[0], rewrapped_packed[1]]) as usize;
            let mut pos = 2usize;
            let mut j = 0usize;
            while j < r_cnt {
                if pos + 22 > rewrapped_packed.len() {
                    return Err(-3);
                }
                let mut d_eoa = [0u8; 20];
                d_eoa.copy_from_slice(&rewrapped_packed[pos..pos + 20]);
                let wl =
                    u16::from_be_bytes([rewrapped_packed[pos + 20], rewrapped_packed[pos + 21]])
                        as usize;
                pos += 22;
                if wl > MAX_WRAPPED_SEED_LEN || pos + wl > rewrapped_packed.len() {
                    return Err(-3);
                }
                let dik = dev_idx_key(&d_eoa);
                let d_plus_one = storage::get_u64(dik.as_slice()) as usize;
                if d_plus_one > 0 {
                    if let Some(mut d_rec) = OwnerDeviceRec::load(d_plus_one - 1) {
                        if d_rec.status == DEV_STATUS_ACTIVE {
                            d_rec.wrap_len = 0;
                            d_rec.wrapped_seed = [0u8; MAX_WRAPPED_SEED_LEN];
                            d_rec.save(d_plus_one - 1);
                        }
                    }
                }
                pos += wl;
                j += 1;
            }
        }
    }

    events::emit(
        &[OWNER_DEVICE_UPDATED, addr_topic(&target_eoa)],
        &(DEV_STATUS_REVOKED as u64).to_be_bytes(),
    );
    ret::write_bool(true);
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

fn handle_get_owner_devices(_args: &CalldataReader) -> Result<(), i32> {
    ensure_primary_owner_in_ring();
    let cnt = storage::get_u64(KEY_DEV_COUNT) as usize;
    unsafe {
        let out = &mut *core::ptr::addr_of_mut!(ID_VIEW_OUT);
        let mut pos = 2usize;
        let mut written = 0u16;
        let mut i = 0usize;
        while i < cnt {
            if let Some(r) = OwnerDeviceRec::load(i) {
                let ll = r.label_len as usize;
                let wl = r.wrap_len as usize;
                let need = 1 + 20 + 8 + 64 + 1 + ll + 2 + wl;
                if pos + need > out.len() {
                    break;
                }
                out[pos] = r.status;
                out[pos + 1..pos + 21].copy_from_slice(&r.eoa);
                out[pos + 21..pos + 29].copy_from_slice(&r.added_block.to_be_bytes());
                out[pos + 29..pos + 93].copy_from_slice(&r.secp_pub64);
                out[pos + 93] = ll as u8;
                pos += 94;
                out[pos..pos + ll].copy_from_slice(&r.label[..ll]);
                pos += ll;
                out[pos..pos + 2].copy_from_slice(&(wl as u16).to_be_bytes());
                pos += 2;
                out[pos..pos + wl].copy_from_slice(&r.wrapped_seed[..wl]);
                pos += wl;
                written += 1;
            }
            i += 1;
        }
        out[0..2].copy_from_slice(&written.to_be_bytes());
        ret::write(&out[..pos]);
    }
    Ok(())
}

// ============================================================================
// Capacity-Capped `GuardianKeychain` (`<= N` Shares Blast-Radius Sharding)
// ============================================================================

fn gk_slot_key(slot_id: usize) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"id:gk:sl:")
        .push_u64_be(slot_id as u64)
}

fn gk_ward_key(ward: &[u8; 20]) -> KeyBuilder<36> {
    KeyBuilder::<36>::new().push(b"id:gk:wd:").push(ward)
}

const FIXED_GK_REC_LEN: usize = 1 + 4 + 4 + 8 + 20 + 32 + 64 + 1; // 134B
const MAX_GK_REC_LEN: usize = FIXED_GK_REC_LEN + MAX_DEV_LABEL_LEN;

struct GuardianSlotRec {
    status: u8,
    assigned_count: u32,
    max_capacity: u32,
    created_block: u64,
    operator_eoa: [u8; 20],
    ed_pub32: [u8; 32],
    secp_pub64: [u8; 64],
    label_len: u8,
    label: [u8; MAX_DEV_LABEL_LEN],
}

impl GuardianSlotRec {
    fn save(&self, slot_id: usize) {
        let ll = (self.label_len as usize).min(MAX_DEV_LABEL_LEN);
        let mut buf = [0u8; MAX_GK_REC_LEN];
        buf[0] = self.status;
        buf[1..5].copy_from_slice(&self.assigned_count.to_be_bytes());
        buf[5..9].copy_from_slice(&self.max_capacity.to_be_bytes());
        buf[9..17].copy_from_slice(&self.created_block.to_be_bytes());
        buf[17..37].copy_from_slice(&self.operator_eoa);
        buf[37..69].copy_from_slice(&self.ed_pub32);
        buf[69..133].copy_from_slice(&self.secp_pub64);
        buf[133] = ll as u8;
        buf[134..134 + ll].copy_from_slice(&self.label[..ll]);
        let k = gk_slot_key(slot_id);
        storage::set(k.as_slice(), &buf[..134 + ll]);
    }

    fn load(slot_id: usize) -> Option<Self> {
        let k = gk_slot_key(slot_id);
        let mut buf = [0u8; MAX_GK_REC_LEN];
        let n = storage::get_into(k.as_slice(), &mut buf)?;
        if n < FIXED_GK_REC_LEN {
            return None;
        }
        let status = buf[0];
        let assigned_count = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let max_capacity = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
        let created_block = u64::from_be_bytes([
            buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15], buf[16],
        ]);
        let mut operator_eoa = [0u8; 20];
        operator_eoa.copy_from_slice(&buf[17..37]);
        let mut ed_pub32 = [0u8; 32];
        ed_pub32.copy_from_slice(&buf[37..69]);
        let mut secp_pub64 = [0u8; 64];
        secp_pub64.copy_from_slice(&buf[69..133]);
        let ll = (buf[133] as usize)
            .min(MAX_DEV_LABEL_LEN)
            .min(n.saturating_sub(FIXED_GK_REC_LEN));
        let mut label = [0u8; MAX_DEV_LABEL_LEN];
        label[..ll].copy_from_slice(&buf[134..134 + ll]);
        Some(Self {
            status,
            assigned_count,
            max_capacity,
            created_block,
            operator_eoa,
            ed_pub32,
            secp_pub64,
            label_len: ll as u8,
            label,
        })
    }

    fn pack_descriptor_132(&self, slot_id: usize) -> [u8; 132] {
        let mut out = [0u8; 132];
        out[0..8].copy_from_slice(&(slot_id as u64).to_be_bytes());
        out[8..12].copy_from_slice(&self.assigned_count.to_be_bytes());
        out[12..16].copy_from_slice(&self.max_capacity.to_be_bytes());
        out[16..36].copy_from_slice(&self.operator_eoa);
        out[36..68].copy_from_slice(&self.ed_pub32);
        out[68..132].copy_from_slice(&self.secp_pub64);
        out
    }
}

fn handle_add_guardian_key_slot(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;

    let operator_eoa = args.address(0).ok_or(-3)?;
    let ed_pub32 = args.bytes32(1).ok_or(-3)?;
    let secp_pub64 = args.dynamic_bytes(2).ok_or(-3)?;
    let max_cap = args.u64(3).ok_or(-3)?;
    let label = args.dynamic_bytes(4).ok_or(-3)?;

    if operator_eoa == [0u8; 20]
        || secp_pub64.len() != 64
        || secp_pub64.iter().all(|&b| b == 0)
        || max_cap == 0
        || max_cap > 1024
        || label.len() > MAX_DEV_LABEL_LEN
    {
        return Err(-23);
    }
    validate_ed25519_prime_point(&ed_pub32)?;

    let cnt = storage::get_u64(KEY_GK_COUNT) as usize;
    if cnt >= MAX_GUARDIAN_SLOTS {
        return Err(-30);
    }

    // Enforce genuine per-slot keypair independence on-chain: reject duplicate operator EOA or pubkey!
    let mut i = 0usize;
    while i < cnt {
        if let Some(s) = GuardianSlotRec::load(i) {
            if s.operator_eoa == operator_eoa
                || s.secp_pub64.as_slice() == secp_pub64
                || s.ed_pub32 == ed_pub32
            {
                return Err(-34);
            }
        }
        i += 1;
    }

    let mut secp_arr = [0u8; 64];
    secp_arr.copy_from_slice(secp_pub64);
    let mut lbl_arr = [0u8; MAX_DEV_LABEL_LEN];
    lbl_arr[..label.len()].copy_from_slice(label);

    let rec = GuardianSlotRec {
        status: SLOT_STATUS_ACTIVE,
        assigned_count: 0,
        max_capacity: max_cap as u32,
        created_block: context::block_number(),
        operator_eoa,
        ed_pub32,
        secp_pub64: secp_arr,
        label_len: label.len() as u8,
        label: lbl_arr,
    };
    rec.save(cnt);
    storage::set_u64(KEY_GK_COUNT, (cnt + 1) as u64);

    events::emit(
        &[
            GUARDIAN_SLOT_ADDED,
            addr_topic(&operator_eoa),
            {
                let mut t = [0u8; 32];
                t[24..32].copy_from_slice(&(cnt as u64).to_be_bytes());
                t
            },
        ],
        &max_cap.to_be_bytes(),
    );
    ret::write_u64_word(cnt as u64);
    Ok(())
}

fn handle_retire_guardian_key_slot(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;
    let slot_id = args.u64(0).ok_or(-3)? as usize;
    let cnt = storage::get_u64(KEY_GK_COUNT) as usize;
    if slot_id >= cnt {
        return Err(-23);
    }
    let mut rec = GuardianSlotRec::load(slot_id).ok_or(-23)?;
    rec.status = SLOT_STATUS_RETIRED;
    rec.save(slot_id);
    ret::write_bool(true);
    Ok(())
}

fn find_slot_for_ward(ward: &[u8; 20]) -> Option<(usize, GuardianSlotRec, bool)> {
    let wk = gk_ward_key(ward);
    let existing_plus_one = storage::get_u64(wk.as_slice()) as usize;
    let cnt = storage::get_u64(KEY_GK_COUNT) as usize;
    if existing_plus_one > 0 && existing_plus_one - 1 < cnt {
        if let Some(rec) = GuardianSlotRec::load(existing_plus_one - 1) {
            return Some((existing_plus_one - 1, rec, true));
        }
    }
    let mut i = 0usize;
    while i < cnt {
        if let Some(rec) = GuardianSlotRec::load(i) {
            if rec.status == SLOT_STATUS_ACTIVE && rec.assigned_count < rec.max_capacity {
                return Some((i, rec, false));
            }
        }
        i += 1;
    }
    None
}

fn handle_preview_available_guardian_slot(args: &CalldataReader) -> Result<(), i32> {
    let ward = args.address(0).ok_or(-3)?;
    let (slot_id, rec, _) = find_slot_for_ward(&ward).ok_or(-35)?;
    let desc = rec.pack_descriptor_132(slot_id);
    ret::write(&desc);
    Ok(())
}

fn handle_allocate_guardian_slot(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let ward = args.address(0).ok_or(-3)?;
    let caller = context::msg_sender();
    if ward == [0u8; 20] || !has_deployed_wasm(&ward) {
        return Err(-28);
    }
    if caller != ward && !is_actor_authorized(&caller) {
        return Err(-21);
    }

    let (slot_id, mut rec, already_bound) = find_slot_for_ward(&ward).ok_or(-35)?;
    if !already_bound {
        rec.assigned_count = rec.assigned_count.saturating_add(1);
        if rec.assigned_count >= rec.max_capacity {
            rec.status = SLOT_STATUS_SEALED_FULL;
        }
        rec.save(slot_id);
        let wk = gk_ward_key(&ward);
        storage::set_u64(wk.as_slice(), (slot_id + 1) as u64);
        events::emit(
            &[
                GUARDIAN_SLOT_ALLOCATED,
                addr_topic(&ward),
                {
                    let mut t = [0u8; 32];
                    t[24..32].copy_from_slice(&(slot_id as u64).to_be_bytes());
                    t
                },
            ],
            &(rec.assigned_count as u64).to_be_bytes(),
        );
    }

    let desc = rec.pack_descriptor_132(slot_id);
    ret::write(&desc);
    Ok(())
}

fn handle_get_guardian_keychain(_args: &CalldataReader) -> Result<(), i32> {
    let cnt = storage::get_u64(KEY_GK_COUNT) as usize;
    unsafe {
        let out = &mut *core::ptr::addr_of_mut!(ID_VIEW_OUT);
        let mut pos = 2usize;
        let mut written = 0u16;
        let mut i = 0usize;
        while i < cnt {
            if let Some(r) = GuardianSlotRec::load(i) {
                let ll = r.label_len as usize;
                let need = 4 + 1 + 4 + 4 + 8 + 20 + 32 + 64 + 1 + ll;
                if pos + need > out.len() {
                    break;
                }
                out[pos..pos + 4].copy_from_slice(&(i as u32).to_be_bytes());
                out[pos + 4] = r.status;
                out[pos + 5..pos + 9].copy_from_slice(&r.assigned_count.to_be_bytes());
                out[pos + 9..pos + 13].copy_from_slice(&r.max_capacity.to_be_bytes());
                out[pos + 13..pos + 21].copy_from_slice(&r.created_block.to_be_bytes());
                out[pos + 21..pos + 41].copy_from_slice(&r.operator_eoa);
                out[pos + 41..pos + 73].copy_from_slice(&r.ed_pub32);
                out[pos + 73..pos + 137].copy_from_slice(&r.secp_pub64);
                out[pos + 137] = ll as u8;
                pos += 138;
                out[pos..pos + ll].copy_from_slice(&r.label[..ll]);
                pos += ll;
                written += 1;
            }
            i += 1;
        }
        out[0..2].copy_from_slice(&written.to_be_bytes());
        ret::write(&out[..pos]);
    }
    Ok(())
}

// ============================================================================
// Unhackable Pedersen-VSS Shamir Secret Sharing + Blinded Homomorphic Recovery
// ============================================================================

fn rec_share_key(idx: usize) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"id:rec:sh:")
        .push_u64_be(idx as u64)
}

fn rec_blinded_key(session_id: u64, idx: usize) -> KeyBuilder<32> {
    KeyBuilder::<32>::new()
        .push(b"id:rec:bl:")
        .push_u64_be(session_id)
        .push_u64_be(idx as u64)
}

struct RecoveryConfig {
    config_epoch: u64,
    threshold: u8,
    share_count: u8,
    timelock_blocks: u64,
}

impl RecoveryConfig {
    fn save(&self) {
        let mut b = [0u8; 18];
        b[0..8].copy_from_slice(&self.config_epoch.to_be_bytes());
        b[8] = self.threshold;
        b[9] = self.share_count;
        b[10..18].copy_from_slice(&self.timelock_blocks.to_be_bytes());
        storage::set(KEY_REC_CFG, &b);
    }

    fn load() -> Option<Self> {
        let mut b = [0u8; 18];
        if storage::get_into(KEY_REC_CFG, &mut b) != Some(18) {
            return None;
        }
        Some(Self {
            config_epoch: u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            threshold: b[8],
            share_count: b[9],
            timelock_blocks: u64::from_be_bytes([
                b[10], b[11], b[12], b[13], b[14], b[15], b[16], b[17],
            ]),
        })
    }
}

const FIXED_SHARE_HDR: usize = 1 + 20 + 8 + 20 + 64 + 32 + 32 + 1; // 178B
const MAX_SHARE_REC_LEN: usize = FIXED_SHARE_HDR + MAX_DEV_LABEL_LEN + 2 + MAX_SHARE_ENV_LEN;

struct RecoveryShareRec {
    share_kind: u8,
    guardian_identity: [u8; 20],
    slot_id: u64,
    operator_eoa: [u8; 20],
    recipient_secp64: [u8; 64],
    p_0: [u8; 32],
    p_1: [u8; 32],
    label_len: u8,
    label: [u8; MAX_DEV_LABEL_LEN],
    env_len: u16,
    envelope: [u8; MAX_SHARE_ENV_LEN],
}

impl RecoveryShareRec {
    fn save(&self, idx: usize) {
        let ll = (self.label_len as usize).min(MAX_DEV_LABEL_LEN);
        let el = (self.env_len as usize).min(MAX_SHARE_ENV_LEN);
        let mut b = [0u8; MAX_SHARE_REC_LEN];
        b[0] = self.share_kind;
        b[1..21].copy_from_slice(&self.guardian_identity);
        b[21..29].copy_from_slice(&self.slot_id.to_be_bytes());
        b[29..49].copy_from_slice(&self.operator_eoa);
        b[49..113].copy_from_slice(&self.recipient_secp64);
        b[113..145].copy_from_slice(&self.p_0);
        b[145..177].copy_from_slice(&self.p_1);
        b[177] = ll as u8;
        b[178..178 + ll].copy_from_slice(&self.label[..ll]);
        let e_off = 178 + ll;
        b[e_off..e_off + 2].copy_from_slice(&(el as u16).to_be_bytes());
        b[e_off + 2..e_off + 2 + el].copy_from_slice(&self.envelope[..el]);
        let k = rec_share_key(idx);
        storage::set(k.as_slice(), &b[..e_off + 2 + el]);
    }

    fn load(idx: usize) -> Option<Self> {
        let k = rec_share_key(idx);
        let mut b = [0u8; MAX_SHARE_REC_LEN];
        let n = storage::get_into(k.as_slice(), &mut b)?;
        if n < FIXED_SHARE_HDR + 2 {
            return None;
        }
        let share_kind = b[0];
        let mut guardian_identity = [0u8; 20];
        guardian_identity.copy_from_slice(&b[1..21]);
        let slot_id =
            u64::from_be_bytes([b[21], b[22], b[23], b[24], b[25], b[26], b[27], b[28]]);
        let mut operator_eoa = [0u8; 20];
        operator_eoa.copy_from_slice(&b[29..49]);
        let mut recipient_secp64 = [0u8; 64];
        recipient_secp64.copy_from_slice(&b[49..113]);
        let mut p_0 = [0u8; 32];
        p_0.copy_from_slice(&b[113..145]);
        let mut p_1 = [0u8; 32];
        p_1.copy_from_slice(&b[145..177]);
        let ll = (b[177] as usize).min(MAX_DEV_LABEL_LEN);
        if n < 178 + ll + 2 {
            return None;
        }
        let mut label = [0u8; MAX_DEV_LABEL_LEN];
        label[..ll].copy_from_slice(&b[178..178 + ll]);
        let e_off = 178 + ll;
        let el = (u16::from_be_bytes([b[e_off], b[e_off + 1]]) as usize)
            .min(MAX_SHARE_ENV_LEN)
            .min(n.saturating_sub(e_off + 2));
        let mut envelope = [0u8; MAX_SHARE_ENV_LEN];
        envelope[..el].copy_from_slice(&b[e_off + 2..e_off + 2 + el]);
        Some(Self {
            share_kind,
            guardian_identity,
            slot_id,
            operator_eoa,
            recipient_secp64,
            p_0,
            p_1,
            label_len: ll as u8,
            label,
            env_len: el as u16,
            envelope,
        })
    }
}

const FIXED_SESS_LEN: usize = 8 + 1 + 1 + 8 + 8 + 8 + 20 + 32 + 64 + 1; // 151B
const MAX_SESS_LEN: usize = FIXED_SESS_LEN + MAX_DEV_LABEL_LEN;

struct RecoverySession {
    session_id: u64,
    status: u8,
    submitted_count: u8,
    initiated_block: u64,
    unlock_block: u64,
    submitted_mask: u64,
    new_owner_eoa: [u8; 20],
    new_device_ed32: [u8; 32],
    new_device_secp64: [u8; 64],
    label_len: u8,
    label: [u8; MAX_DEV_LABEL_LEN],
}

impl RecoverySession {
    fn save(&self) {
        let ll = (self.label_len as usize).min(MAX_DEV_LABEL_LEN);
        let mut b = [0u8; MAX_SESS_LEN];
        b[0..8].copy_from_slice(&self.session_id.to_be_bytes());
        b[8] = self.status;
        b[9] = self.submitted_count;
        b[10..18].copy_from_slice(&self.initiated_block.to_be_bytes());
        b[18..26].copy_from_slice(&self.unlock_block.to_be_bytes());
        b[26..34].copy_from_slice(&self.submitted_mask.to_be_bytes());
        b[34..54].copy_from_slice(&self.new_owner_eoa);
        b[54..86].copy_from_slice(&self.new_device_ed32);
        b[86..150].copy_from_slice(&self.new_device_secp64);
        b[150] = ll as u8;
        b[151..151 + ll].copy_from_slice(&self.label[..ll]);
        storage::set(KEY_REC_SESS, &b[..151 + ll]);
    }

    fn load() -> Option<Self> {
        let mut b = [0u8; MAX_SESS_LEN];
        let n = storage::get_into(KEY_REC_SESS, &mut b)?;
        if n < FIXED_SESS_LEN {
            return None;
        }
        let ll = (b[150] as usize)
            .min(MAX_DEV_LABEL_LEN)
            .min(n.saturating_sub(FIXED_SESS_LEN));
        let mut new_owner_eoa = [0u8; 20];
        new_owner_eoa.copy_from_slice(&b[34..54]);
        let mut new_device_ed32 = [0u8; 32];
        new_device_ed32.copy_from_slice(&b[54..86]);
        let mut new_device_secp64 = [0u8; 64];
        new_device_secp64.copy_from_slice(&b[86..150]);
        let mut label = [0u8; MAX_DEV_LABEL_LEN];
        label[..ll].copy_from_slice(&b[151..151 + ll]);
        Some(Self {
            session_id: u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            status: b[8],
            submitted_count: b[9],
            initiated_block: u64::from_be_bytes([
                b[10], b[11], b[12], b[13], b[14], b[15], b[16], b[17],
            ]),
            unlock_block: u64::from_be_bytes([
                b[18], b[19], b[20], b[21], b[22], b[23], b[24], b[25],
            ]),
            submitted_mask: u64::from_be_bytes([
                b[26], b[27], b[28], b[29], b[30], b[31], b[32], b[33],
            ]),
            new_owner_eoa,
            new_device_ed32,
            new_device_secp64,
            label_len: ll as u8,
            label,
        })
    }
}

/// Evaluates `P(x_i) = sum_{k=0}^{t-1} (x_i)^k C_k` via Horner's rule over `<B>`.
fn eval_vss_poly_point(commits: &[[u8; 32]], t: usize, x_i: u64) -> Result<[u8; 32], i32> {
    let x_sc = scalar_from_u64(x_i);
    let mut acc = commits[t - 1];
    let mut k = t - 1;
    while k > 0 {
        k -= 1;
        acc = ec_elgamal_lincomb(&x_sc, &acc, &SCALAR_ONE_BYTES, &commits[k]).ok_or(-37)?;
    }
    Ok(acc)
}

fn handle_configure_shamir_recovery(args: &CalldataReader) -> Result<(), i32> {
    let caller = context::msg_sender();
    check_owner(&caller)?;
    ensure_primary_owner_in_ring();

    let threshold = args.u64(0).ok_or(-3)? as usize;
    let timelock_blocks = args.u64(1).ok_or(-3)?;
    let vss_commits_packed = args.dynamic_bytes(2).ok_or(-3)?;
    let shares_packed = args.dynamic_bytes(3).ok_or(-3)?;

    if threshold < 2
        || threshold > MAX_SHAMIR_THRESHOLD
        || timelock_blocks > 100_000
        || vss_commits_packed.len() != threshold * 64
        || shares_packed.is_empty()
    {
        return Err(-23);
    }

    let share_count = shares_packed[0] as usize;
    if share_count < threshold || share_count > MAX_SHAMIR_SHARES {
        return Err(-23);
    }

    let mut commits_0 = [[0u8; 32]; MAX_SHAMIR_THRESHOLD];
    let mut commits_1 = [[0u8; 32]; MAX_SHAMIR_THRESHOLD];
    let mut k = 0usize;
    while k < threshold {
        commits_0[k].copy_from_slice(&vss_commits_packed[k * 32..(k + 1) * 32]);
        validate_ed25519_prime_point(&commits_0[k])?;
        let off1 = (threshold + k) * 32;
        commits_1[k].copy_from_slice(&vss_commits_packed[off1..off1 + 32]);
        validate_ed25519_prime_point(&commits_1[k])?;
        k += 1;
    }

    let me = context::self_address();
    let mut pos = 1usize;
    let mut idx = 0usize;
    while idx < share_count {
        // [kind:1][guardianId:20][slotId:8 BE][operatorEoa:20][secpPub64:64][lblLen:1][lbl][envLen:2 BE][env]
        if pos + 114 > shares_packed.len() {
            return Err(-3);
        }
        let kind = shares_packed[pos];
        if kind != SHARE_KIND_GUARDIAN_SLOT
            && kind != SHARE_KIND_DIRECT_EOA
            && kind != SHARE_KIND_SELF_PASSPHRASE
        {
            return Err(-23);
        }
        let mut guardian_id = [0u8; 20];
        guardian_id.copy_from_slice(&shares_packed[pos + 1..pos + 21]);
        let slot_id = u64::from_be_bytes([
            shares_packed[pos + 21],
            shares_packed[pos + 22],
            shares_packed[pos + 23],
            shares_packed[pos + 24],
            shares_packed[pos + 25],
            shares_packed[pos + 26],
            shares_packed[pos + 27],
            shares_packed[pos + 28],
        ]);
        let mut op_eoa = [0u8; 20];
        op_eoa.copy_from_slice(&shares_packed[pos + 29..pos + 49]);
        let mut rec_secp = [0u8; 64];
        rec_secp.copy_from_slice(&shares_packed[pos + 49..pos + 113]);
        let ll = shares_packed[pos + 113] as usize;
        pos += 114;
        if ll > MAX_DEV_LABEL_LEN || pos + ll + 2 > shares_packed.len() {
            return Err(-3);
        }
        let mut lbl_arr = [0u8; MAX_DEV_LABEL_LEN];
        lbl_arr[..ll].copy_from_slice(&shares_packed[pos..pos + ll]);
        pos += ll;
        let el = u16::from_be_bytes([shares_packed[pos], shares_packed[pos + 1]]) as usize;
        pos += 2;
        if el == 0 || el > MAX_SHARE_ENV_LEN || pos + el > shares_packed.len() {
            return Err(-3);
        }
        let mut env_arr = [0u8; MAX_SHARE_ENV_LEN];
        env_arr[..el].copy_from_slice(&shares_packed[pos..pos + el]);
        pos += el;

        if kind == SHARE_KIND_GUARDIAN_SLOT {
            if guardian_id == [0u8; 20] || op_eoa == [0u8; 20] {
                return Err(-23);
            }
            guard_and_promote_outbound_hfs(&guardian_id)?;
            let alloc_cd = CallEncoder::<68>::new(const {
                selector("allocateGuardianSlot(address)")
            })
            .push_address(&me);
            let raw_desc = call::call_raw(&guardian_id, alloc_cd.as_slice())?;
            if raw_desc.len() < 132 {
                return Err(-36);
            }
            let mut desc = [0u8; 132];
            desc.copy_from_slice(&raw_desc[..132]);
            let alloc_slot = u64::from_be_bytes([
                desc[0], desc[1], desc[2], desc[3], desc[4], desc[5], desc[6], desc[7],
            ]);
            if alloc_slot != slot_id
                || desc[16..36] != op_eoa
                || desc[68..132] != rec_secp
            {
                return Err(-36);
            }
        } else if kind == SHARE_KIND_DIRECT_EOA && op_eoa == [0u8; 20] {
            return Err(-23);
        }

        let x_i = (idx + 1) as u64;
        let p_0 = eval_vss_poly_point(&commits_0, threshold, x_i)?;
        let p_1 = eval_vss_poly_point(&commits_1, threshold, x_i)?;

        let rec = RecoveryShareRec {
            share_kind: kind,
            guardian_identity: guardian_id,
            slot_id,
            operator_eoa: op_eoa,
            recipient_secp64: rec_secp,
            p_0,
            p_1,
            label_len: ll as u8,
            label: lbl_arr,
            env_len: el as u16,
            envelope: env_arr,
        };
        rec.save(idx);
        idx += 1;
    }

    let prev_epoch = RecoveryConfig::load().map(|c| c.config_epoch).unwrap_or(0);
    let new_epoch = prev_epoch + 1;
    let cfg = RecoveryConfig {
        config_epoch: new_epoch,
        threshold: threshold as u8,
        share_count: share_count as u8,
        timelock_blocks,
    };
    cfg.save();

    // Cancel any pre-existing open recovery session on reconfiguration
    if let Some(mut sess) = RecoverySession::load() {
        if sess.status == REC_STATUS_COLLECTING || sess.status == REC_STATUS_TIMELOCKED {
            sess.status = REC_STATUS_CANCELLED;
            sess.save();
        }
    }

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&new_epoch.to_be_bytes());
    ev[8..16].copy_from_slice(&(threshold as u64).to_be_bytes());
    ev[16..24].copy_from_slice(&(share_count as u64).to_be_bytes());
    events::emit(&[SHAMIR_CONFIGURED, addr_topic(&caller)], &ev);
    ret::write_u64_word(new_epoch);
    Ok(())
}

fn handle_initiate_recovery(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let cfg = RecoveryConfig::load().ok_or(-38)?;
    if cfg.threshold < 2 {
        return Err(-38);
    }

    let new_owner = args.address(0).ok_or(-3)?;
    let new_secp64 = args.dynamic_bytes(1).ok_or(-3)?;
    let new_ed32 = args.bytes32(2).ok_or(-3)?;
    let label = args.dynamic_bytes(3).ok_or(-3)?;

    let caller = context::msg_sender();
    if caller != new_owner
        || new_owner == [0u8; 20]
        || is_owner_eoa(&new_owner)
        || new_secp64.len() != 64
        || new_secp64.iter().all(|&b| b == 0)
        || label.len() > MAX_DEV_LABEL_LEN
    {
        return Err(-23);
    }
    validate_ed25519_prime_point(&new_ed32)?;

    let now = context::block_number();
    let prev_id = if let Some(prev) = RecoverySession::load() {
        // Prevent stranger from overwriting a threshold-met timelocked session before stale window
        if prev.status == REC_STATUS_TIMELOCKED && now <= prev.unlock_block.saturating_add(256) {
            return Err(-40);
        }
        prev.session_id
    } else {
        0
    };

    let session_id = prev_id + 1;
    let mut secp_arr = [0u8; 64];
    secp_arr.copy_from_slice(new_secp64);
    let eff_lbl = if label.is_empty() {
        b"Recovered Device".as_slice()
    } else {
        label
    };
    let mut lbl_arr = [0u8; MAX_DEV_LABEL_LEN];
    lbl_arr[..eff_lbl.len()].copy_from_slice(eff_lbl);

    let sess = RecoverySession {
        session_id,
        status: REC_STATUS_COLLECTING,
        submitted_count: 0,
        initiated_block: now,
        unlock_block: 0,
        submitted_mask: 0,
        new_owner_eoa: new_owner,
        new_device_ed32: new_ed32,
        new_device_secp64: secp_arr,
        label_len: eff_lbl.len() as u8,
        label: lbl_arr,
    };
    sess.save();

    events::emit(
        &[RECOVERY_INITIATED, addr_topic(&new_owner), new_ed32],
        &session_id.to_be_bytes(),
    );
    ret::write_u64_word(session_id);
    Ok(())
}

fn verify_blinded_share_proof(
    identity_addr: &[u8; 20],
    session_id: u64,
    share_idx: usize,
    new_owner_eoa: &[u8; 20],
    y_new: &[u8; 32],
    p_0: &[u8; 32],
    p_1: &[u8; 32],
    proof: &[u8],
) -> Option<[u8; 96]> {
    if proof.len() != BLINDED_SHARE_PROOF_LEN {
        return None;
    }
    let mut r_pt = [0u8; 32];
    let mut m_0 = [0u8; 32];
    let mut z_0 = [0u8; 32];
    let mut w_0 = [0u8; 32];
    let mut m_1 = [0u8; 32];
    let mut z_1 = [0u8; 32];
    let mut w_1 = [0u8; 32];
    let mut c = [0u8; 32];
    let mut u_r = [0u8; 32];
    let mut u_m0 = [0u8; 32];
    let mut u_mu0 = [0u8; 32];
    let mut u_m1 = [0u8; 32];
    let mut u_mu1 = [0u8; 32];

    r_pt.copy_from_slice(&proof[0..32]);
    m_0.copy_from_slice(&proof[32..64]);
    z_0.copy_from_slice(&proof[64..96]);
    w_0.copy_from_slice(&proof[96..128]);
    m_1.copy_from_slice(&proof[128..160]);
    z_1.copy_from_slice(&proof[160..192]);
    w_1.copy_from_slice(&proof[192..224]);
    c.copy_from_slice(&proof[224..256]);
    u_r.copy_from_slice(&proof[256..288]);
    u_m0.copy_from_slice(&proof[288..320]);
    u_mu0.copy_from_slice(&proof[320..352]);
    u_m1.copy_from_slice(&proof[352..384]);
    u_mu1.copy_from_slice(&proof[384..416]);

    if r_pt == [0u8; 32] || r_pt == IDENTITY_POINT_BYTES || !scalar_is_canonical(&c) {
        return None;
    }

    // 1. Homomorphic Pedersen VSS share verification for Limb 0 & Limb 1:
    //    `z_{i,b} * B + w_{i,b} * H_bp == M_{i,b} + P_{i,b}`
    let zw_0 = ec_elgamal_lincomb(&z_0, &ED25519_BASEPOINT_BYTES, &w_0, &BP_H_BLIND_BYTES)?;
    let mp_0 = ec_elgamal_lincomb(&SCALAR_ONE_BYTES, &m_0, &SCALAR_ONE_BYTES, p_0)?;
    if zw_0 != mp_0 {
        return None;
    }

    let zw_1 = ec_elgamal_lincomb(&z_1, &ED25519_BASEPOINT_BYTES, &w_1, &BP_H_BLIND_BYTES)?;
    let mp_1 = ec_elgamal_lincomb(&SCALAR_ONE_BYTES, &m_1, &SCALAR_ONE_BYTES, p_1)?;
    if zw_1 != mp_1 {
        return None;
    }

    // 2. Fiat-Shamir Schnorr proof of knowledge of `r_i` on `R_i` and `(m_{i,b}, mu_{i,b})` on `M_{i,b}`:
    let neg_c = scalar_neg(&c);
    let t_r = ec_elgamal_lincomb(&u_r, &ED25519_BASEPOINT_BYTES, &neg_c, &r_pt)?;
    let u0_pt = ec_elgamal_lincomb(&u_m0, &ED25519_BASEPOINT_BYTES, &u_mu0, &BP_H_BLIND_BYTES)?;
    let t_m0 = ec_elgamal_lincomb(&SCALAR_ONE_BYTES, &u0_pt, &neg_c, &m_0)?;
    let u1_pt = ec_elgamal_lincomb(&u_m1, &ED25519_BASEPOINT_BYTES, &u_mu1, &BP_H_BLIND_BYTES)?;
    let t_m1 = ec_elgamal_lincomb(&SCALAR_ONE_BYTES, &u1_pt, &neg_c, &m_1)?;

    let mut pre = [0u8; 495];
    pre[0..23].copy_from_slice(b"SLX_SHAMIR_BLIND_POK_V1");
    pre[23..43].copy_from_slice(identity_addr);
    pre[43..51].copy_from_slice(&session_id.to_be_bytes());
    pre[51..59].copy_from_slice(&(share_idx as u64).to_be_bytes());
    pre[59..79].copy_from_slice(new_owner_eoa);
    pre[79..111].copy_from_slice(y_new);
    pre[111..143].copy_from_slice(p_0);
    pre[143..175].copy_from_slice(p_1);
    pre[175..399].copy_from_slice(&proof[0..224]);
    pre[399..431].copy_from_slice(&t_r);
    pre[431..463].copy_from_slice(&t_m0);
    pre[463..495].copy_from_slice(&t_m1);

    let expected_c = scalar_from_hash_nonzero(&hps_sdk::crypto::keccak256_host(&pre));
    if c != expected_c {
        return None;
    }

    let mut stored_96 = [0u8; 96];
    stored_96[0..32].copy_from_slice(&r_pt);
    stored_96[32..64].copy_from_slice(&z_0);
    stored_96[64..96].copy_from_slice(&z_1);
    Some(stored_96)
}

fn handle_submit_recovery_share(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let cfg = RecoveryConfig::load().ok_or(-38)?;
    let mut sess = RecoverySession::load().ok_or(-38)?;

    let session_id = args.u64(0).ok_or(-3)?;
    let share_idx = args.u64(1).ok_or(-3)? as usize;
    let proof = args.dynamic_bytes(2).ok_or(-3)?;

    if sess.session_id != session_id
        || (sess.status != REC_STATUS_COLLECTING && sess.status != REC_STATUS_TIMELOCKED)
        || share_idx >= cfg.share_count as usize
        || (sess.submitted_mask & (1u64 << share_idx)) != 0
    {
        return Err(-23);
    }

    let share = RecoveryShareRec::load(share_idx).ok_or(-38)?;
    let caller = context::msg_sender();
    match share.share_kind {
        SHARE_KIND_GUARDIAN_SLOT | SHARE_KIND_DIRECT_EOA => {
            let valid_guardian_id =
                share.guardian_identity != [0u8; 20] && caller == share.guardian_identity;
            if caller != share.operator_eoa && !valid_guardian_id {
                return Err(-21);
            }
        }
        SHARE_KIND_SELF_PASSPHRASE => {
            if caller != sess.new_owner_eoa {
                return Err(-21);
            }
        }
        _ => return Err(-23),
    }

    let me = context::self_address();
    let stored_96 = verify_blinded_share_proof(
        &me,
        session_id,
        share_idx,
        &sess.new_owner_eoa,
        &sess.new_device_ed32,
        &share.p_0,
        &share.p_1,
        proof,
    )
    .ok_or(-41)?;

    let bk = rec_blinded_key(session_id, share_idx);
    storage::set(bk.as_slice(), &stored_96);

    sess.submitted_mask |= 1u64 << share_idx;
    sess.submitted_count = sess.submitted_count.saturating_add(1);
    if sess.status == REC_STATUS_COLLECTING && sess.submitted_count >= cfg.threshold {
        sess.status = REC_STATUS_TIMELOCKED;
        sess.unlock_block = context::block_number().saturating_add(cfg.timelock_blocks);
    }
    sess.save();

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&session_id.to_be_bytes());
    ev[8..16].copy_from_slice(&(share_idx as u64).to_be_bytes());
    ev[16..24].copy_from_slice(&(sess.submitted_count as u64).to_be_bytes());
    events::emit(&[RECOVERY_SHARE_SUBMITTED, addr_topic(&caller)], &ev);
    ret::write_u64_word(sess.submitted_count as u64);
    Ok(())
}

fn handle_cancel_recovery(_args: &CalldataReader) -> Result<(), i32> {
    require_authorized()?;
    let caller = context::msg_sender();
    let mut sess = RecoverySession::load().ok_or(-38)?;
    if sess.status != REC_STATUS_COLLECTING && sess.status != REC_STATUS_TIMELOCKED {
        return Err(-23);
    }
    sess.status = REC_STATUS_CANCELLED;
    sess.save();
    events::emit(
        &[RECOVERY_CANCELLED, addr_topic(&caller)],
        &sess.session_id.to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_finalize_recovery(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let cfg = RecoveryConfig::load().ok_or(-38)?;
    let mut sess = RecoverySession::load().ok_or(-38)?;

    let session_id = args.u64(0).ok_or(-3)?;
    let revoke_existing = args.bool(1).ok_or(-3)?;
    let wrapped_seed = args.dynamic_bytes(2).ok_or(-3)?;

    let caller = context::msg_sender();
    if sess.session_id != session_id
        || sess.status != REC_STATUS_TIMELOCKED
        || sess.submitted_count < cfg.threshold
        || caller != sess.new_owner_eoa
        || wrapped_seed.len() > MAX_WRAPPED_SEED_LEN
    {
        return Err(-21);
    }
    if context::block_number() < sess.unlock_block {
        return Err(-39); // Timelock window not yet elapsed!
    }

    ensure_primary_owner_in_ring();
    if revoke_existing {
        revoke_all_passkeys_internal();
        revoke_all_owner_devices_internal();
        storage::set_address(KEY_OWNER, &sess.new_owner_eoa);
    }

    let ll = sess.label_len as usize;
    upsert_owner_device_internal(
        &sess.new_owner_eoa,
        &sess.new_device_secp64,
        &sess.label[..ll],
        wrapped_seed,
    )?;

    sess.status = REC_STATUS_FINALIZED;
    sess.save();

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&session_id.to_be_bytes());
    ev[8..16].copy_from_slice(&(u64::from(revoke_existing)).to_be_bytes());
    events::emit(&[RECOVERY_FINALIZED, addr_topic(&sess.new_owner_eoa)], &ev);
    ret::write_bool(true);
    Ok(())
}

fn handle_get_recovery_state(_args: &CalldataReader) -> Result<(), i32> {
    let cfg = RecoveryConfig::load().unwrap_or(RecoveryConfig {
        config_epoch: 0,
        threshold: 0,
        share_count: 0,
        timelock_blocks: 0,
    });
    let sess_opt = RecoverySession::load();

    unsafe {
        let out = &mut *core::ptr::addr_of_mut!(ID_VIEW_OUT);
        out[0..8].copy_from_slice(&cfg.config_epoch.to_be_bytes());
        out[8] = cfg.threshold;
        out[9] = cfg.share_count;
        let (sess_status, sub_cnt, sess_id, init_blk, unlock_blk, sub_mask) =
            if let Some(ref s) = sess_opt {
                (
                    s.status,
                    s.submitted_count,
                    s.session_id,
                    s.initiated_block,
                    s.unlock_block,
                    s.submitted_mask,
                )
            } else {
                (REC_STATUS_NONE, 0, 0, 0, 0, 0)
            };
        out[10] = sess_status;
        out[11] = sub_cnt;
        out[12..20].copy_from_slice(&cfg.timelock_blocks.to_be_bytes());
        out[20..28].copy_from_slice(&sess_id.to_be_bytes());
        out[28..36].copy_from_slice(&init_blk.to_be_bytes());
        out[36..44].copy_from_slice(&unlock_blk.to_be_bytes());
        out[44..52].copy_from_slice(&sub_mask.to_be_bytes());
        let mut pos = 52usize;

        if let Some(ref s) = sess_opt {
            if s.session_id > 0 {
                let ll = s.label_len as usize;
                out[pos..pos + 20].copy_from_slice(&s.new_owner_eoa);
                out[pos + 20..pos + 52].copy_from_slice(&s.new_device_ed32);
                out[pos + 52..pos + 116].copy_from_slice(&s.new_device_secp64);
                out[pos + 116] = ll as u8;
                pos += 117;
                out[pos..pos + ll].copy_from_slice(&s.label[..ll]);
                pos += ll;
            }
        }

        let mut i = 0usize;
        while i < cfg.share_count as usize {
            if let Some(sh) = RecoveryShareRec::load(i) {
                let ll = sh.label_len as usize;
                let el = sh.env_len as usize;
                let has_blinded = sess_id > 0 && (sub_mask & (1u64 << i)) != 0;
                let need =
                    2 + 20 + 8 + 20 + 64 + 64 + 1 + ll + 2 + el + 1 + if has_blinded { 96 } else { 0 };
                if pos + need > out.len() {
                    break;
                }
                out[pos] = i as u8;
                out[pos + 1] = sh.share_kind;
                out[pos + 2..pos + 22].copy_from_slice(&sh.guardian_identity);
                out[pos + 22..pos + 30].copy_from_slice(&sh.slot_id.to_be_bytes());
                out[pos + 30..pos + 50].copy_from_slice(&sh.operator_eoa);
                out[pos + 50..pos + 114].copy_from_slice(&sh.recipient_secp64);
                out[pos + 114..pos + 146].copy_from_slice(&sh.p_0);
                out[pos + 146..pos + 178].copy_from_slice(&sh.p_1);
                out[pos + 178] = ll as u8;
                pos += 179;
                out[pos..pos + ll].copy_from_slice(&sh.label[..ll]);
                pos += ll;
                out[pos..pos + 2].copy_from_slice(&(el as u16).to_be_bytes());
                pos += 2;
                out[pos..pos + el].copy_from_slice(&sh.envelope[..el]);
                pos += el;
                if has_blinded {
                    let bk = rec_blinded_key(sess_id, i);
                    let mut bl = [0u8; 96];
                    if storage::get_into(bk.as_slice(), &mut bl) == Some(96) {
                        out[pos] = 1;
                        out[pos + 1..pos + 97].copy_from_slice(&bl);
                        pos += 97;
                    } else {
                        out[pos] = 0;
                        pos += 1;
                    }
                } else {
                    out[pos] = 0;
                    pos += 1;
                }
            }
            i += 1;
        }

        ret::write(&out[..pos]);
    }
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

fn handle_initialize_with_passkey(args: &CalldataReader) -> Result<(), i32> {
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

    if handle_str.is_empty()
        || handle_str.len() > 64
        || nick_str.is_empty()
        || nick_str.len() > 32
    {
        return Err(-23);
    }

    let self_addr = context::self_address();
    if session_delegate == self_addr {
        return Err(-23);
    }
    let slot0 = PasskeySlotRec::parse_init_desc(passkey_desc, context::block_number())?;
    store_validated_encryption_keys(&self_addr, secp_pub64, &ed_pub32)?;
    if !full_name.is_empty() || !billing_addr.is_empty() || !shipping_addr.is_empty() {
        store_contact_fields_internal(&self_addr, full_name, billing_addr, shipping_addr)?;
    }

    // Root custody belongs to the hardware Passkey ring (`KEY_OWNER = self_address()`).
    storage::set_address(KEY_OWNER, &self_addr);
    storage::set(KEY_HANDLE, handle_str);
    storage::set(KEY_NICKNAME, nick_str);
    storage::set_u64(KEY_INIT, 1);
    slot0.save(0);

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

/// Upgrade an existing EOA-owned `Identity` (with `0` active Passkeys) into hardware Passkey-Root
/// custody, converting the caller EOA into a revocable `SessionDelegate`.
fn handle_enroll_first_passkey(args: &CalldataReader) -> Result<(), i32> {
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
    let slot0 = PasskeySlotRec::parse_init_desc(passkey_desc, context::block_number())?;
    let idx = allocate_passkey_slot(&slot0)?;

    let self_addr = context::self_address();
    revoke_all_owner_devices_internal();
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

/// Zero-storage-write pairing announcement signed by the one-time QR `pairEoa` (`msg_sender()`).
/// Immune to `-106` storage-cap griefing while delivering `(passkeyDesc, ek1600)` to Device 1 via logs.
fn handle_announce_passkey_pairing(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    let passkey_desc = args.dynamic_bytes(0).ok_or(-3)?;
    let ek_1600 = args.dynamic_bytes(1).ok_or(-3)?;
    if ek_1600.len() != HYBRID_KEM_EK_LEN || passkey_desc.len() > 256 {
        return Err(-23);
    }
    let parsed = PasskeySlotRec::parse_init_desc(passkey_desc, context::block_number())?;
    let pair_eoa = context::msg_sender();

    let mut payload = [0u8; 2 + 256 + HYBRID_KEM_EK_LEN];
    let dl = passkey_desc.len();
    payload[0..2].copy_from_slice(&(dl as u16).to_be_bytes());
    payload[2..2 + dl].copy_from_slice(passkey_desc);
    payload[2 + dl..2 + dl + HYBRID_KEM_EK_LEN].copy_from_slice(ek_1600);
    events::emit(
        &[
            PASSKEY_PAIR_ANNOUNCED,
            addr_topic(&pair_eoa),
            parsed.cred_id_hash,
        ],
        &payload[..2 + dl + HYBRID_KEM_EK_LEN],
    );
    ret::write_bool(true);
    Ok(())
}

/// Add a secondary Passkey slot (`1..3`), authenticated by an existing active Passkey assertion,
/// optionally authorizing `new_delegate` and emitting `sealed_e2ee` (`0` or `1660B` `ML-KEM-1024` wrap).
fn handle_add_passkey_with_assertion(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if get_master_key_addr() != [0u8; 20] {
        return Err(ERR_DUAL_AUTH_REQUIRED);
    }
    let auth_slot = args.u64(0).ok_or(-3)?;
    let new_desc = args.dynamic_bytes(1).ok_or(-3)?;
    let new_delegate = args.address(2).ok_or(-3)?;
    let sealed_e2ee = args.dynamic_bytes(3).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(4).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(5).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(6).ok_or(-3)?;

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
    pre[0..17].copy_from_slice(b"SLX_PASSKEY_ADD_1");
    pre[17..33].copy_from_slice(&context::chain_id());
    pre[33..53].copy_from_slice(&self_addr);
    pre[53..61].copy_from_slice(&pk_nonce.to_be_bytes());
    pre[61..93].copy_from_slice(&desc_hash);
    pre[93..113].copy_from_slice(&new_delegate);
    pre[113..145].copy_from_slice(&seal_hash);
    let chal32 = hps_sdk::crypto::sha256(&pre);

    verify_passkey_and_maybe_commit(
        auth_slot,
        &chal32,
        auth_data,
        client_data_json,
        sig_raw,
        true,
    )?;
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));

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

/// Remove a Passkey slot (`0..3`), zeroing its `60B` `PRF` backup, optionally revoking a paired
/// `SessionDelegate`, and optionally rotating `Identity` E2EE keys + surviving slots' `60B` wraps.
fn handle_remove_passkey_with_assertion(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if get_master_key_addr() != [0u8; 20] {
        return Err(ERR_DUAL_AUTH_REQUIRED);
    }
    let auth_slot = args.u64(0).ok_or(-3)?;
    let target_slot = args.u64(1).ok_or(-3)? as usize;
    let revoke_delegate = args.address(2).ok_or(-3)?;
    let new_secp64 = args.dynamic_bytes(3).ok_or(-3)?;
    let new_ed32 = args.bytes32(4).ok_or(-3)?;
    let rewrapped_packed = args.dynamic_bytes(5).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(6).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(7).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(8).ok_or(-3)?;

    if target_slot >= MAX_PASSKEY_SLOTS {
        return Err(-23);
    }
    if count_active_passkeys() <= 1 {
        return Err(-33); // Cannot remove the last active Passkey!
    }
    let mut target_rec = PasskeySlotRec::load(target_slot).ok_or(-23)?;
    if target_rec.status != PASSKEY_STATUS_ACTIVE {
        return Err(-23);
    }

    let self_addr = context::self_address();
    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    let secp_hash = hps_sdk::crypto::keccak256_host(new_secp64);
    let wrap_hash = hps_sdk::crypto::keccak256_host(rewrapped_packed);
    let mut pre = [0u8; 20 + 16 + 20 + 8 + 8 + 20 + 32 + 32 + 32];
    pre[0..20].copy_from_slice(b"SLX_PASSKEY_REMOVE_1");
    pre[20..36].copy_from_slice(&context::chain_id());
    pre[36..56].copy_from_slice(&self_addr);
    pre[56..64].copy_from_slice(&pk_nonce.to_be_bytes());
    pre[64..72].copy_from_slice(&(target_slot as u64).to_be_bytes());
    pre[72..92].copy_from_slice(&revoke_delegate);
    pre[92..124].copy_from_slice(&secp_hash);
    pre[124..156].copy_from_slice(&new_ed32);
    pre[156..188].copy_from_slice(&wrap_hash);
    let chal32 = hps_sdk::crypto::sha256(&pre);

    verify_passkey_and_maybe_commit(
        auth_slot,
        &chal32,
        auth_data,
        client_data_json,
        sig_raw,
        true,
    )?;
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));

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
            if rewrapped_packed.len() != 1 + cnt * (1 + PRF_WRAPPED_E2EE_LEN) || cnt > MAX_PASSKEY_SLOTS {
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
                                .copy_from_slice(&rewrapped_packed[off + 1..off + 1 + PRF_WRAPPED_E2EE_LEN]);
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
    revoke_all_owner_devices_internal();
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

fn handle_set_initial_master_key(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-20);
    }
    if get_master_key_addr() != [0u8; 20] {
        return Err(ERR_DUAL_AUTH_REQUIRED);
    }
    let master_addr = args.address(0).ok_or(-3)?;
    let master_wrapped60 = args.dynamic_bytes(1).ok_or(-3)?;
    let auth_slot = args.u64(2).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(3).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(4).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(5).ok_or(-3)?;

    let self_addr = context::self_address();
    if master_addr == [0u8; 20] || master_addr == self_addr {
        return Err(-23);
    }
    if !master_wrapped60.is_empty() && master_wrapped60.len() != PRF_WRAPPED_E2EE_LEN {
        return Err(-23);
    }

    let pk_nonce = storage::get_u64(KEY_PASSKEY_NONCE);
    let wrap_hash = hps_sdk::crypto::keccak256_host(master_wrapped60);
    let mut pre = [0u8; 20 + 16 + 20 + 8 + 20 + 32];
    pre[0..20].copy_from_slice(b"SLX_PASSKEY_INIT_MK1");
    pre[20..36].copy_from_slice(&context::chain_id());
    pre[36..56].copy_from_slice(&self_addr);
    pre[56..64].copy_from_slice(&pk_nonce.to_be_bytes());
    pre[64..84].copy_from_slice(&master_addr);
    pre[84..116].copy_from_slice(&wrap_hash);
    let chal32 = hps_sdk::crypto::sha256(&pre);

    verify_passkey_and_maybe_commit(
        auth_slot,
        &chal32,
        auth_data,
        client_data_json,
        sig_raw,
        true,
    )?;
    storage::set_u64(KEY_PASSKEY_NONCE, pk_nonce.saturating_add(1));
    store_master_key_and_wrap(&master_addr, master_wrapped60)?;
    ret::write_bool(true);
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
    revoke_all_owner_devices_internal();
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
        let owner_b = [0x62u8; 20];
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

        // Plain `transferOwnership` clears stale encryption keys automatically
        let xfer = CallEncoder::<64>::new(const { selector("transferOwnership(address)") })
            .push_address(&owner_b);
        mock::transact_as(owner_a, id_hps, xfer.as_slice()).unwrap();
        let cleared = mock::transact_as(owner_b, id_hps, &selector("ed25519PubKey()")).unwrap();
        assert_eq!(cleared.as_slice(), &[0u8; 32]);
    }

    fn abi_pad_bytes(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut lw = [0u8; 32];
        lw[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
        out.extend_from_slice(&lw);
        out.extend_from_slice(b);
        out.resize(out.len() + (32 - b.len() % 32) % 32, 0);
        out
    }

    fn derive_mask_pair(
        id_addr: &[u8; 20],
        session_id: u64,
        share_idx: usize,
        r_pt: &[u8; 32],
        y_new: &[u8; 32],
        k_shared: &[u8; 32],
    ) -> ([u8; 32], [u8; 32]) {
        let build = |tag: &[u8; 20]| -> [u8; 32] {
            let mut p = Vec::with_capacity(152);
            p.extend_from_slice(tag);
            p.extend_from_slice(id_addr);
            p.extend_from_slice(&session_id.to_be_bytes());
            p.extend_from_slice(&(share_idx as u64).to_be_bytes());
            p.extend_from_slice(r_pt);
            p.extend_from_slice(y_new);
            p.extend_from_slice(k_shared);
            scalar_from_hash_nonzero(&keccak256(&p))
        };
        (
            build(b"SLX_SHAMIR_MASK_M0V1"),
            build(b"SLX_SHAMIR_MASK_M1V1"),
        )
    }

    fn build_blinded_proof_416(
        id_addr: &[u8; 20],
        session_id: u64,
        share_idx: usize,
        new_owner_eoa: &[u8; 20],
        y_new: &[u8; 32],
        p_0: &[u8; 32],
        p_1: &[u8; 32],
        s_0: &[u8; 32],
        g_0: &[u8; 32],
        s_1: &[u8; 32],
        g_1: &[u8; 32],
        r_seed: u8,
    ) -> [u8; 416] {
        use hps_sdk::bulletproofs::{scalar_add, scalar_mul};
        let r_sc = scalar_from_hash_nonzero(&[r_seed; 32]);
        let zero = [0u8; 32];
        let r_pt =
            ec_elgamal_lincomb(&r_sc, &ED25519_BASEPOINT_BYTES, &zero, &IDENTITY_POINT_BYTES)
                .unwrap();
        let k_pt = ec_elgamal_lincomb(&r_sc, y_new, &zero, &IDENTITY_POINT_BYTES).unwrap();
        let (m0, m1) = derive_mask_pair(id_addr, session_id, share_idx, &r_pt, y_new, &k_pt);
        let mu0 = scalar_from_hash_nonzero(&keccak256(&[r_seed, 0xA0]));
        let mu1 = scalar_from_hash_nonzero(&keccak256(&[r_seed, 0xA1]));

        let m_pt0 = ec_elgamal_lincomb(&m0, &ED25519_BASEPOINT_BYTES, &mu0, &BP_H_BLIND_BYTES)
            .unwrap();
        let m_pt1 = ec_elgamal_lincomb(&m1, &ED25519_BASEPOINT_BYTES, &mu1, &BP_H_BLIND_BYTES)
            .unwrap();
        let z0 = scalar_add(s_0, &m0);
        let w0 = scalar_add(g_0, &mu0);
        let z1 = scalar_add(s_1, &m1);
        let w1 = scalar_add(g_1, &mu1);

        let kr = scalar_from_hash_nonzero(&keccak256(&[r_seed, 0xB0]));
        let km0 = scalar_from_hash_nonzero(&keccak256(&[r_seed, 0xB1]));
        let kmu0 = scalar_from_hash_nonzero(&keccak256(&[r_seed, 0xB2]));
        let km1 = scalar_from_hash_nonzero(&keccak256(&[r_seed, 0xB3]));
        let kmu1 = scalar_from_hash_nonzero(&keccak256(&[r_seed, 0xB4]));

        let t_r =
            ec_elgamal_lincomb(&kr, &ED25519_BASEPOINT_BYTES, &zero, &IDENTITY_POINT_BYTES)
                .unwrap();
        let t_m0 = ec_elgamal_lincomb(&km0, &ED25519_BASEPOINT_BYTES, &kmu0, &BP_H_BLIND_BYTES)
            .unwrap();
        let t_m1 = ec_elgamal_lincomb(&km1, &ED25519_BASEPOINT_BYTES, &kmu1, &BP_H_BLIND_BYTES)
            .unwrap();

        let mut proof = [0u8; 416];
        proof[0..32].copy_from_slice(&r_pt);
        proof[32..64].copy_from_slice(&m_pt0);
        proof[64..96].copy_from_slice(&z0);
        proof[96..128].copy_from_slice(&w0);
        proof[128..160].copy_from_slice(&m_pt1);
        proof[160..192].copy_from_slice(&z1);
        proof[192..224].copy_from_slice(&w1);

        let mut pre = [0u8; 495];
        pre[0..23].copy_from_slice(b"SLX_SHAMIR_BLIND_POK_V1");
        pre[23..43].copy_from_slice(id_addr);
        pre[43..51].copy_from_slice(&session_id.to_be_bytes());
        pre[51..59].copy_from_slice(&(share_idx as u64).to_be_bytes());
        pre[59..79].copy_from_slice(new_owner_eoa);
        pre[79..111].copy_from_slice(y_new);
        pre[111..143].copy_from_slice(p_0);
        pre[143..175].copy_from_slice(p_1);
        pre[175..399].copy_from_slice(&proof[0..224]);
        pre[399..431].copy_from_slice(&t_r);
        pre[431..463].copy_from_slice(&t_m0);
        pre[463..495].copy_from_slice(&t_m1);

        let c = scalar_from_hash_nonzero(&keccak256(&pre));
        let ur = scalar_add(&kr, &scalar_mul(&c, &r_sc));
        let um0 = scalar_add(&km0, &scalar_mul(&c, &m0));
        let umu0 = scalar_add(&kmu0, &scalar_mul(&c, &mu0));
        let um1 = scalar_add(&km1, &scalar_mul(&c, &m1));
        let umu1 = scalar_add(&kmu1, &scalar_mul(&c, &mu1));

        proof[224..256].copy_from_slice(&c);
        proof[256..288].copy_from_slice(&ur);
        proof[288..320].copy_from_slice(&um0);
        proof[320..352].copy_from_slice(&umu0);
        proof[352..384].copy_from_slice(&um1);
        proof[384..416].copy_from_slice(&umu1);
        proof
    }

    #[test]
    fn v4_multi_device_keychain_slots_and_pedersen_vss_shamir_recovery() {
        use hps_sdk::bulletproofs::{scalar_add, scalar_mul, scalar_sub};
        mock::reset();
        mock::set_block_number(500);

        let alice_id = [0xA1; 20];
        let ward2_id = [0xA2; 20];
        let ward3_id = [0xA3; 20];
        let oracle_id = [0xB0; 20];
        let dummy_hps = [0xD0; 20];

        let dev1_eoa = [0x11; 20];
        let dev2_eoa = [0x12; 20];
        let dev3_new_eoa = [0x13; 20];
        let oracle_admin = [0x20; 20];
        let oracle_slot0_eoa = [0x21; 20];
        let oracle_slot1_eoa = [0x22; 20];
        let friend_eoa = [0x31; 20];

        mock::register_hps(alice_id, dispatch_calldata);
        mock::register_hps(ward2_id, dispatch_calldata);
        mock::register_hps(ward3_id, dispatch_calldata);
        mock::register_hps(oracle_id, dispatch_calldata);
        mock::register_hps(dummy_hps, dummy_target_hps);

        mock::transact_as(dev1_eoa, alice_id, &init_identity_cd(dev1_eoa, b"alice.id")).unwrap();
        mock::transact_as(oracle_admin, oracle_id, &init_identity_cd(oracle_admin, b"oracle.id"))
            .unwrap();

        // 1. Multi-Device Owner Ring: add `dev2_eoa`, verify `dev2_eoa` has full owner authority,
        //    remove `dev1_eoa` (auto-promotes `dev2_eoa` to primary owner), and block removing last owner (-33).
        let add_dev2 = {
            let mut cd = Vec::new();
            cd.extend_from_slice(&selector("addOwnerDevice(address,bytes,string,bytes)"));
            let mut w = [0u8; 32];
            w[12..32].copy_from_slice(&dev2_eoa);
            cd.extend_from_slice(&w);
            let t1 = abi_pad_bytes(&[0x72u8; 64]);
            let t2 = abi_pad_bytes(b"Phone Slate");
            let t3 = abi_pad_bytes(&[0xEEu8; 112]);
            let mut o = [0u8; 32];
            o[24..32].copy_from_slice(&128u64.to_be_bytes());
            cd.extend_from_slice(&o);
            o[24..32].copy_from_slice(&((128 + t1.len()) as u64).to_be_bytes());
            cd.extend_from_slice(&o);
            o[24..32].copy_from_slice(&((128 + t1.len() + t2.len()) as u64).to_be_bytes());
            cd.extend_from_slice(&o);
            cd.extend_from_slice(&t1);
            cd.extend_from_slice(&t2);
            cd.extend_from_slice(&t3);
            cd
        };
        mock::transact_as(dev1_eoa, alice_id, &add_dev2).unwrap();

        // Secondary device `dev2_eoa` executes HFS calls on behalf of `alice_id`!
        let r_exec = mock::transact_as(
            dev2_eoa,
            alice_id,
            &encode_exec(dummy_hps, &[0xAA, 0xBB, 0xCC, 0xDD]),
        )
        .unwrap();
        assert_eq!(r_exec[31], 42);

        // Remove `dev1_eoa` -> `dev2_eoa` promoted to primary owner; removing `dev2_eoa` now reverts -33!
        let mk_rm_dev = |target: [u8; 20]| -> Vec<u8> {
            let mut cd = Vec::new();
            cd.extend_from_slice(&selector("removeOwnerDevice(address,bytes,bytes32,bytes)"));
            let mut w = [0u8; 32];
            w[12..32].copy_from_slice(&target);
            cd.extend_from_slice(&w);
            let empty_b = abi_pad_bytes(&[]);
            let mut o = [0u8; 32];
            o[24..32].copy_from_slice(&128u64.to_be_bytes());
            cd.extend_from_slice(&o);
            cd.extend_from_slice(&[0u8; 32]);
            o[24..32].copy_from_slice(&((128 + empty_b.len()) as u64).to_be_bytes());
            cd.extend_from_slice(&o);
            cd.extend_from_slice(&empty_b);
            cd.extend_from_slice(&empty_b);
            cd
        };
        mock::transact_as(dev2_eoa, alice_id, &mk_rm_dev(dev1_eoa)).unwrap();
        assert_eq!(mock::transact_as(dev2_eoa, alice_id, &mk_rm_dev(dev2_eoa)), Err(-33));

        // 2. Stateless Biometric Oracle registers 2 isolated `GuardianKeychain` slots with `maxCapacity = 1` each!
        let (_, slot0_ed) =
            hps_sdk::vrf::mock_crypto::derive_ed25519_keypair(&[0x51; 32], b"slot0");
        let (_, slot1_ed) =
            hps_sdk::vrf::mock_crypto::derive_ed25519_keypair(&[0x52; 32], b"slot1");
        let slot0_secp = [0x81u8; 64];
        let slot1_secp = [0x82u8; 64];

        let mk_add_slot =
            |op: [u8; 20], ed: [u8; 32], secp: [u8; 64], cap: u64, lbl: &[u8]| -> Vec<u8> {
                let mut cd = Vec::new();
                cd.extend_from_slice(&selector(
                    "addGuardianKeySlot(address,bytes32,bytes,uint64,string)",
                ));
                let mut w = [0u8; 32];
                w[12..32].copy_from_slice(&op);
                cd.extend_from_slice(&w);
                cd.extend_from_slice(&ed);
                let tb1 = abi_pad_bytes(&secp);
                let tb2 = abi_pad_bytes(lbl);
                let mut o = [0u8; 32];
                o[24..32].copy_from_slice(&160u64.to_be_bytes());
                cd.extend_from_slice(&o);
                let mut cw = [0u8; 32];
                cw[24..32].copy_from_slice(&cap.to_be_bytes());
                cd.extend_from_slice(&cw);
                o[24..32].copy_from_slice(&((160 + tb1.len()) as u64).to_be_bytes());
                cd.extend_from_slice(&o);
                cd.extend_from_slice(&tb1);
                cd.extend_from_slice(&tb2);
                cd
            };

        mock::transact_as(
            oracle_admin,
            oracle_id,
            &mk_add_slot(oracle_slot0_eoa, slot0_ed, slot0_secp, 1, b"Enclave #0"),
        )
        .unwrap();
        // Reusing same keypair across slots is rejected (-34)!
        assert_eq!(
            mock::transact_as(
                oracle_admin,
                oracle_id,
                &mk_add_slot(oracle_slot0_eoa, slot0_ed, slot0_secp, 1, b"Dup"),
            ),
            Err(-34)
        );
        mock::transact_as(
            oracle_admin,
            oracle_id,
            &mk_add_slot(oracle_slot1_eoa, slot1_ed, slot1_secp, 1, b"Enclave #1"),
        )
        .unwrap();

        // 3. Split full 256-bit secret (`0xFE..` with MSB > ED25519_L!) into `2-of-3` Pedersen-VSS shares:
        //    Share #0 = Biometric Oracle Slot #0, Share #1 = Trusted Friend EOA, Share #2 = Self Passphrase
        let mut full_secret_32 = [0u8; 32];
        for (i, b) in full_secret_32.iter_mut().enumerate() {
            *b = 0xFEu8.wrapping_sub((i as u8) * 5);
        }
        let mut l0 = [0u8; 32];
        let mut l1 = [0u8; 32];
        l0[0..16].copy_from_slice(&full_secret_32[0..16]);
        l1[0..16].copy_from_slice(&full_secret_32[16..32]);

        let a0_1 = scalar_from_hash_nonzero(&[0x31; 32]);
        let g0_0 = scalar_from_hash_nonzero(&[0x32; 32]);
        let g0_1 = scalar_from_hash_nonzero(&[0x33; 32]);

        let a1_1 = scalar_from_hash_nonzero(&[0x41; 32]);
        let g1_0 = scalar_from_hash_nonzero(&[0x42; 32]);
        let g1_1 = scalar_from_hash_nonzero(&[0x43; 32]);

        let c0_0 =
            ec_elgamal_lincomb(&l0, &ED25519_BASEPOINT_BYTES, &g0_0, &BP_H_BLIND_BYTES).unwrap();
        let c0_1 =
            ec_elgamal_lincomb(&a0_1, &ED25519_BASEPOINT_BYTES, &g0_1, &BP_H_BLIND_BYTES).unwrap();
        let c1_0 =
            ec_elgamal_lincomb(&l1, &ED25519_BASEPOINT_BYTES, &g1_0, &BP_H_BLIND_BYTES).unwrap();
        let c1_1 =
            ec_elgamal_lincomb(&a1_1, &ED25519_BASEPOINT_BYTES, &g1_1, &BP_H_BLIND_BYTES).unwrap();

        let mut vss_commits = Vec::with_capacity(128);
        vss_commits.extend_from_slice(&c0_0);
        vss_commits.extend_from_slice(&c0_1);
        vss_commits.extend_from_slice(&c1_0);
        vss_commits.extend_from_slice(&c1_1);

        let eval_share = |x: u64| -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
            let xs = scalar_from_u64(x);
            let s0 = scalar_add(&l0, &scalar_mul(&a0_1, &xs));
            let gm0 = scalar_add(&g0_0, &scalar_mul(&g0_1, &xs));
            let s1 = scalar_add(&l1, &scalar_mul(&a1_1, &xs));
            let gm1 = scalar_add(&g1_0, &scalar_mul(&g1_1, &xs));
            let p0 =
                ec_elgamal_lincomb(&s0, &ED25519_BASEPOINT_BYTES, &gm0, &BP_H_BLIND_BYTES).unwrap();
            let p1 =
                ec_elgamal_lincomb(&s1, &ED25519_BASEPOINT_BYTES, &gm1, &BP_H_BLIND_BYTES).unwrap();
            (s0, gm0, s1, gm1, p0, p1)
        };
        let sh0 = eval_share(1);
        let _sh1 = eval_share(2);
        let sh2 = eval_share(3);

        let mut shares_packed = vec![3u8];
        let push_sh = |dst: &mut Vec<u8>,
                       kind: u8,
                       gid: [u8; 20],
                       slot: u64,
                       op: [u8; 20],
                       secp: [u8; 64],
                       lbl: &[u8],
                       env: &[u8]| {
            dst.push(kind);
            dst.extend_from_slice(&gid);
            dst.extend_from_slice(&slot.to_be_bytes());
            dst.extend_from_slice(&op);
            dst.extend_from_slice(&secp);
            dst.push(lbl.len() as u8);
            dst.extend_from_slice(lbl);
            dst.extend_from_slice(&(env.len() as u16).to_be_bytes());
            dst.extend_from_slice(env);
        };
        push_sh(
            &mut shares_packed,
            SHARE_KIND_GUARDIAN_SLOT,
            oracle_id,
            0,
            oracle_slot0_eoa,
            slot0_secp,
            b"Biometric Oracle",
            &[0xC0u8; 160],
        );
        push_sh(
            &mut shares_packed,
            SHARE_KIND_DIRECT_EOA,
            [0u8; 20],
            0,
            friend_eoa,
            [0x88u8; 64],
            b"Trusted Friend",
            &[0xC1u8; 160],
        );
        push_sh(
            &mut shares_packed,
            SHARE_KIND_SELF_PASSPHRASE,
            [0u8; 20],
            0,
            [0u8; 20],
            [0u8; 64],
            b"Recovery Passphrase",
            &[0xC2u8; 160],
        );

        let cfg_cd = {
            let mut cd = Vec::new();
            cd.extend_from_slice(&selector(
                "configureShamirRecovery(uint64,uint64,bytes,bytes)",
            ));
            let mut w = [0u8; 32];
            w[24..32].copy_from_slice(&2u64.to_be_bytes()); // threshold = 2
            cd.extend_from_slice(&w);
            w[24..32].copy_from_slice(&5u64.to_be_bytes()); // timelock = 5 blocks
            cd.extend_from_slice(&w);
            let tb1 = abi_pad_bytes(&vss_commits);
            let tb2 = abi_pad_bytes(&shares_packed);
            let mut o = [0u8; 32];
            o[24..32].copy_from_slice(&128u64.to_be_bytes());
            cd.extend_from_slice(&o);
            o[24..32].copy_from_slice(&((128 + tb1.len()) as u64).to_be_bytes());
            cd.extend_from_slice(&o);
            cd.extend_from_slice(&tb1);
            cd.extend_from_slice(&tb2);
            cd
        };
        mock::transact_as(dev2_eoa, alice_id, &cfg_cd).unwrap();

        // Verify Slot #0 auto-sealed (`maxCapacity = 1`), so `ward2_id` rolls over to Slot #1,
        // and `ward3_id` hits `-35` (`ERR_KEYCHAIN_CAPACITY_EXHAUSTED`)!
        let alloc_w2 = CallEncoder::<68>::new(const { selector("allocateGuardianSlot(address)") })
            .push_address(&ward2_id);
        let d2 = mock::transact_as(oracle_admin, oracle_id, alloc_w2.as_slice()).unwrap();
        assert_eq!(u64::from_be_bytes(d2[0..8].try_into().unwrap()), 1); // rolled over to Slot #1!
        let alloc_w3 = CallEncoder::<68>::new(const { selector("allocateGuardianSlot(address)") })
            .push_address(&ward3_id);
        assert_eq!(
            mock::transact_as(oracle_admin, oracle_id, alloc_w3.as_slice()),
            Err(-35)
        );

        // 4. First recovery attempt onto `dev3_new_eoa` -> owner `dev2_eoa` vetoes during timelock!
        let (y_new_sc, y_new_pub) =
            hps_sdk::vrf::mock_crypto::derive_ed25519_keypair(&[0x99; 32], &alice_id);
        let init_rec_cd = {
            let mut cd = Vec::new();
            cd.extend_from_slice(&selector("initiateRecovery(address,bytes,bytes32,string)"));
            let mut w = [0u8; 32];
            w[12..32].copy_from_slice(&dev3_new_eoa);
            cd.extend_from_slice(&w);
            let tb1 = abi_pad_bytes(&[0x73u8; 64]);
            let tb2 = abi_pad_bytes(b"New Laptop");
            let mut o = [0u8; 32];
            o[24..32].copy_from_slice(&128u64.to_be_bytes());
            cd.extend_from_slice(&o);
            cd.extend_from_slice(&y_new_pub);
            o[24..32].copy_from_slice(&((128 + tb1.len()) as u64).to_be_bytes());
            cd.extend_from_slice(&o);
            cd.extend_from_slice(&tb1);
            cd.extend_from_slice(&tb2);
            cd
        };
        let s1_raw = mock::transact_as(dev3_new_eoa, alice_id, &init_rec_cd).unwrap();
        assert_eq!(s1_raw[31], 1);
        mock::transact_as(dev2_eoa, alice_id, &selector("cancelRecovery()")).unwrap();

        // 5. Legitimate recovery session #2: Biometric Oracle (idx 0) + Passphrase (idx 2) submit blinded proofs!
        let s2_raw = mock::transact_as(dev3_new_eoa, alice_id, &init_rec_cd).unwrap();
        assert_eq!(s2_raw[31], 2);

        let mk_sub_cd = |sess_id: u64, idx: u64, proof: &[u8; 416]| -> Vec<u8> {
            let mut cd = Vec::new();
            cd.extend_from_slice(&selector("submitRecoveryShare(uint64,uint64,bytes)"));
            let mut w = [0u8; 32];
            w[24..32].copy_from_slice(&sess_id.to_be_bytes());
            cd.extend_from_slice(&w);
            w[24..32].copy_from_slice(&idx.to_be_bytes());
            cd.extend_from_slice(&w);
            let mut o = [0u8; 32];
            o[24..32].copy_from_slice(&96u64.to_be_bytes());
            cd.extend_from_slice(&o);
            cd.extend_from_slice(&abi_pad_bytes(proof));
            cd
        };

        let mut forged_proof = build_blinded_proof_416(
            &alice_id,
            2,
            0,
            &dev3_new_eoa,
            &y_new_pub,
            &sh0.4,
            &sh0.5,
            &sh0.0,
            &sh0.1,
            &sh0.2,
            &sh0.3,
            0x11,
        );
        forged_proof[64] ^= 0x01; // corrupt blinded share `z_0`
        assert_eq!(
            mock::transact_as(oracle_slot0_eoa, alice_id, &mk_sub_cd(2, 0, &forged_proof)),
            Err(-41)
        );

        let valid_proof0 = build_blinded_proof_416(
            &alice_id,
            2,
            0,
            &dev3_new_eoa,
            &y_new_pub,
            &sh0.4,
            &sh0.5,
            &sh0.0,
            &sh0.1,
            &sh0.2,
            &sh0.3,
            0x11,
        );
        mock::transact_as(oracle_slot0_eoa, alice_id, &mk_sub_cd(2, 0, &valid_proof0)).unwrap();

        let valid_proof2 = build_blinded_proof_416(
            &alice_id,
            2,
            2,
            &dev3_new_eoa,
            &y_new_pub,
            &sh2.4,
            &sh2.5,
            &sh2.0,
            &sh2.1,
            &sh2.2,
            &sh2.3,
            0x22,
        );
        mock::transact_as(dev3_new_eoa, alice_id, &mk_sub_cd(2, 2, &valid_proof2)).unwrap();

        // Unblind & Lagrange-interpolate `full_secret_32` in `Device_New` local RAM using `y_new_sc`!
        // For x_0 = 1 and x_2 = 3: lambda_0(0) = 3 / (3 - 1) = 3 * inv(2), lambda_2(0) = 1 / (1 - 3) = -inv(2)
        let y_bytes = y_new_sc.to_bytes();
        let unblind = |idx: usize, prf: &[u8; 416]| -> ([u8; 32], [u8; 32]) {
            let mut r_pt = [0u8; 32];
            r_pt.copy_from_slice(&prf[0..32]);
            let k_pt =
                ec_elgamal_lincomb(&y_bytes, &r_pt, &[0u8; 32], &IDENTITY_POINT_BYTES).unwrap();
            let (m0, m1) = derive_mask_pair(&alice_id, 2, idx, &r_pt, &y_new_pub, &k_pt);
            let mut z0 = [0u8; 32];
            let mut z1 = [0u8; 32];
            z0.copy_from_slice(&prf[64..96]);
            z1.copy_from_slice(&prf[160..192]);
            (scalar_sub(&z0, &m0), scalar_sub(&z1, &m1))
        };
        let (u0_0, u0_1) = unblind(0, &valid_proof0);
        let (u2_0, u2_1) = unblind(2, &valid_proof2);
        assert_eq!(u0_0, sh0.0);
        assert_eq!(u2_0, sh2.0);

        // `inv(2) mod ℓ = ((ℓ - 1) >> 1) + 1`
        let inv2 = {
            let mut m1 = hps_sdk::vrf::SCALAR_MINUS_ONE_BYTES;
            for i in 0..32 {
                let next_bit = if i + 1 < 32 { (m1[i + 1] & 1) << 7 } else { 0 };
                m1[i] = (m1[i] >> 1) | next_bit;
            }
            scalar_add(&m1, &SCALAR_ONE_BYTES)
        };
        let lam0 = scalar_mul(&scalar_from_u64(3), &inv2); // 3/2
        let lam2 = scalar_neg(&inv2); // -1/2
        let rec_l0 = scalar_add(&scalar_mul(&lam0, &u0_0), &scalar_mul(&lam2, &u2_0));
        let rec_l1 = scalar_add(&scalar_mul(&lam0, &u0_1), &scalar_mul(&lam2, &u2_1));
        let mut recovered_32 = [0u8; 32];
        recovered_32[0..16].copy_from_slice(&rec_l0[0..16]);
        recovered_32[16..32].copy_from_slice(&rec_l1[0..16]);
        assert_eq!(recovered_32, full_secret_32);

        // Finalizing before timelock (block 500 < 505) reverts `-39`!
        let fin_cd = {
            let mut cd = Vec::new();
            cd.extend_from_slice(&selector("finalizeRecovery(uint64,bool,bytes)"));
            let mut w = [0u8; 32];
            w[24..32].copy_from_slice(&2u64.to_be_bytes());
            cd.extend_from_slice(&w);
            w = [0u8; 32];
            w[31] = 1; // revokeExistingDevices = true
            cd.extend_from_slice(&w);
            let mut o = [0u8; 32];
            o[24..32].copy_from_slice(&96u64.to_be_bytes());
            cd.extend_from_slice(&o);
            cd.extend_from_slice(&abi_pad_bytes(&[0xFAu8; 112]));
            cd
        };
        assert_eq!(mock::transact_as(dev3_new_eoa, alice_id, &fin_cd), Err(-39));

        // Advance past timelock -> `finalizeRecovery` succeeds, revokes `dev2_eoa`, promotes `dev3_new_eoa`!
        mock::set_block_number(505);
        mock::transact_as(dev3_new_eoa, alice_id, &fin_cd).unwrap();

        let own_after = mock::transact_as(dev3_new_eoa, alice_id, &selector("owner()")).unwrap();
        assert_eq!(&own_after[12..32], &dev3_new_eoa);
        assert_eq!(
            mock::transact_as(
                dev2_eoa,
                alice_id,
                &encode_exec(dummy_hps, &[0x11, 0x22, 0x33, 0x44])
            ),
            Err(-21)
        );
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
        assert_eq!(u64::from_be_bytes(ver[24..32].try_into().unwrap()), 8);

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
    fn pq_custody_slh_dsa_lock_hybrid_kem_and_zero_onchain_wrapped_seed() {
        mock::reset();
        let chain_a = [0xA1u8; 16];
        let chain_b = [0xB2u8; 16];
        mock::set_chain_id(chain_a);

        use hps_sdk::pq::slx_crypto;
        let roots1 = slx_crypto::sovereign::derive_sovereign_roots(b"alice-master-pq-seed-v1", 0).unwrap();
        let roots2 = slx_crypto::sovereign::derive_sovereign_roots(b"alice-rotated-pq-seed-v2", 0).unwrap();
        let alice_eoa = roots1.sender;
        let new_eoa = roots2.sender;
        let alice_id = [0x77u8; 20];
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

        let mut init_cd = Vec::new();
        init_cd.extend_from_slice(&selector("initializeWithKeys(address,string,string,bytes,bytes32)"));
        let mut head = Vec::new();
        let mut tail = Vec::new();
        let mut w_addr = [0u8; 32];
        w_addr[12..32].copy_from_slice(&alice_eoa);
        head.extend_from_slice(&w_addr);
        for dyn_arg in [b"alice.pq".as_slice(), b"Alice PQ".as_slice(), &secp64[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(5 * 32 + tail.len() as u64).to_be_bytes());
            head.extend_from_slice(&off);
            push_dyn(&mut tail, dyn_arg);
        }
        head.extend_from_slice(&ed32);
        init_cd.extend_from_slice(&head);
        init_cd.extend_from_slice(&tail);
        mock::transact_as(alice_eoa, alice_id, &init_cd).unwrap();

        // 1. Adding a secondary device MUST NOT store wrapped_seed on-chain (HNDL defense: wrap_len == 0)
        let dev2_eoa = [0x55u8; 20];
        let mut add_dev_cd = Vec::new();
        add_dev_cd.extend_from_slice(&selector("addOwnerDevice(address,bytes,string,bytes)"));
        let mut d_head = Vec::new();
        let mut d_tail = Vec::new();
        let mut w2 = [0u8; 32];
        w2[12..32].copy_from_slice(&dev2_eoa);
        d_head.extend_from_slice(&w2);
        for dyn_arg in [
            &[0x66u8; 64][..],
            b"Phone".as_slice(),
            &[0xEEu8; 112][..],
        ] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(4 * 32 + d_tail.len() as u64).to_be_bytes());
            d_head.extend_from_slice(&off);
            push_dyn(&mut d_tail, dyn_arg);
        }
        add_dev_cd.extend_from_slice(&d_head);
        add_dev_cd.extend_from_slice(&d_tail);
        mock::transact_as(alice_eoa, alice_id, &add_dev_cd).unwrap();

        let devs_raw = mock::transact_as(alice_eoa, alice_id, &selector("getOwnerDevices()")).unwrap();
        // Ensure the 112B 0xEE payload never appears anywhere in on-chain `getOwnerDevices()` output
        assert!(!devs_raw.windows(16).any(|w| w == [0xEEu8; 16]));

        // 2. Store 1,600-byte Hybrid ML-KEM-1024 + X25519 encapsulation key
        let (ek1600, _dk3200) = slx_crypto::pq::hybrid_kem_keygen_from_seed(&[0x33u8; 32]).unwrap();
        let mut kem_cd = Vec::new();
        kem_cd.extend_from_slice(&selector("setHybridKemKey(bytes)"));
        let mut off32 = [0u8; 32];
        off32[31] = 32;
        kem_cd.extend_from_slice(&off32);
        push_dyn(&mut kem_cd, &ek1600);
        mock::transact_as(alice_eoa, alice_id, &kem_cd).unwrap();

        let got_kem = mock::transact_as(alice_eoa, alice_id, &selector("hybridKemPubKey()")).unwrap();
        assert_eq!(got_kem.len(), 1600);
        assert_eq!(&got_kem[..], &ek1600[..]);

        // 3. Bind PQ root (`roots1.pq_root_hash`) -> classical `transferOwnership` is permanently locked (-42)
        let mut bind_cd = Vec::new();
        bind_cd.extend_from_slice(&selector("bindPqRoot(bytes32)"));
        bind_cd.extend_from_slice(&roots1.pq_root_hash);
        mock::transact_as(alice_eoa, alice_id, &bind_cd).unwrap();

        let mut xfer_cd = Vec::new();
        xfer_cd.extend_from_slice(&selector("transferOwnership(address)"));
        let mut wn = [0u8; 32];
        wn[12..32].copy_from_slice(&new_eoa);
        xfer_cd.extend_from_slice(&wn);
        assert_eq!(
            mock::transact_as(alice_eoa, alice_id, &xfer_cd),
            Err(ERR_PQ_CUSTODY_LOCKED)
        );

        // 4. Sign `rotateCustodyPq` with `SLH-DSA-SHAKE-128s` bound to `chain_a`
        let (ek2, _) = slx_crypto::pq::hybrid_kem_keygen_from_seed(&[0x77u8; 32]).unwrap();
        let kem2_hash = slx_crypto::pq::blake3_domain_hash(b"SLX_ID_KEM_EK_HASH_V1", &ek2);
        let mut pre = [0u8; 128];
        pre[0..16].copy_from_slice(&chain_a);
        pre[16..36].copy_from_slice(&alice_id);
        pre[36..44].copy_from_slice(&0u64.to_le_bytes());
        pre[44..64].copy_from_slice(&new_eoa);
        pre[64..96].copy_from_slice(&roots2.pq_root_hash);
        pre[96..128].copy_from_slice(&kem2_hash);
        let digest = slx_crypto::pq::blake3_domain_hash(b"SLX_IDENTITY_PQ_CUSTODY_V1", &pre);
        let slh_sig = slx_crypto::pq::slh_sign(&roots1.slh_sk, &digest, b"unit-test").unwrap();

        let mut rot_cd = Vec::new();
        rot_cd.extend_from_slice(&selector("rotateCustodyPq(address,bytes32,bytes,bytes,bytes)"));
        let mut r_head = Vec::new();
        let mut r_tail = Vec::new();
        r_head.extend_from_slice(&wn);
        r_head.extend_from_slice(&roots2.pq_root_hash);
        for dyn_arg in [&ek2[..], &roots1.slh_pk[..], &slh_sig[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(5 * 32 + r_tail.len() as u64).to_be_bytes());
            r_head.extend_from_slice(&off);
            push_dyn(&mut r_tail, dyn_arg);
        }
        rot_cd.extend_from_slice(&r_head);
        rot_cd.extend_from_slice(&r_tail);

        // Cross-subnet replay on `chain_b` MUST fail with `ERR_PQ_SIG_INVALID` (-43)!
        mock::set_chain_id(chain_b);
        assert_eq!(
            mock::transact_as(dev2_eoa, alice_id, &rot_cd),
            Err(ERR_PQ_SIG_INVALID)
        );

        // On `chain_a`, even an unprivileged relayer (`[0x99; 20]`) can submit the valid PQ rotation!
        mock::set_chain_id(chain_a);
        mock::transact_as([0x99u8; 20], alice_id, &rot_cd).unwrap();

        let own_after = mock::transact_as(new_eoa, alice_id, &selector("owner()")).unwrap();
        assert_eq!(&own_after[12..32], &new_eoa);
        let pq_n = mock::transact_as(new_eoa, alice_id, &selector("pqNonce()")).unwrap();
        assert_eq!(u64::from_be_bytes(pq_n[24..32].try_into().unwrap()), 1);
    }

    #[test]
    fn seedless_passkey_v7_custody_loopholes_and_pairing() {
        mock::reset();
        let chain_id = [0x51u8; 16];
        mock::set_chain_id(chain_id);
        mock::set_block_number(500);

        let sess_eoa = [0x11u8; 20];
        let dev2_sess = [0x22u8; 20];
        let wiped_sess = [0x33u8; 20];
        let pair_eoa = [0x44u8; 20];
        let relayer_eoa = [0x88u8; 20];
        let alice_id = [0xAAu8; 20];
        let target_hps = [0xBBu8; 20];
        mock::register_hps_with_code_hash(alice_id, [0x77u8; 32], dispatch_calldata);
        mock::register_hps_with_code_hash(target_hps, [0x78u8; 32], |raw| {
            let Some((sel, _)) = CalldataReader::parse(raw) else {
                return -1;
            };
            if sel == const { selector("ping()") } {
                let caller = context::msg_sender();
                ret::write_address(&caller);
                return 0;
            }
            -2
        });

        let push_dyn = |dst: &mut Vec<u8>, bytes: &[u8]| {
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
            dst.extend_from_slice(&lw);
            dst.extend_from_slice(bytes);
            dst.resize(dst.len() + (32 - bytes.len() % 32) % 32, 0);
        };
        let pack_desc = |pk64: &[u8; 64],
                         cred_hash: [u8; 32],
                         rp_hash: [u8; 32],
                         flags: u8,
                         mod_tag: u8,
                         lbl: &[u8],
                         prf60: &[u8]|
         -> Vec<u8> {
            let mut d = Vec::new();
            d.push(64u8);
            d.extend_from_slice(pk64);
            d.extend_from_slice(&cred_hash);
            d.extend_from_slice(&rp_hash);
            d.push(flags);
            d.push(mod_tag);
            d.push(lbl.len() as u8);
            d.extend_from_slice(lbl);
            d.push(prf60.len() as u8);
            d.extend_from_slice(prf60);
            d
        };

        let rp_id_hash = hps_sdk::crypto::sha256(b"superlexicon.com");
        let seed_slot0 = [0x3Au8; 32];
        let (pk0, _) =
            hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(&seed_slot0, b"k0")
                .unwrap();
        let seed_slot1 = [0x5Cu8; 32];
        let (pk1, _) =
            hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(&seed_slot1, b"k1")
                .unwrap();

        let desc0 = pack_desc(
            &pk0,
            [0xA0u8; 32],
            rp_id_hash,
            0x1D, // UP | UV | BE | BS (iCloud Keychain synced)
            2,    // Fingerprint (Mac TouchID)
            b"Mac - TouchID",
            &[],
        );

        // Valid secp64 + canonical Edwards25519 basepoint for E2EE keys
        let secp64 = [0x42u8; 64];
        let ed32 = ED25519_BASEPOINT_BYTES;

        // 1. Seedless 1-block `initializeWithPasskey`
        let mut init_cd = Vec::new();
        init_cd.extend_from_slice(&selector(
            "initializeWithPasskey(address,string,string,bytes,bytes32,string,string,string,bytes)",
        ));
        let mut head = Vec::new();
        let mut tail = Vec::new();
        let mut w_sess = [0u8; 32];
        w_sess[12..32].copy_from_slice(&sess_eoa);
        head.extend_from_slice(&w_sess);
        let dyn_items: [&[u8]; 7] = [
            b"alice.pk",
            b"Alice",
            &secp64,
            b"",
            b"",
            b"",
            &desc0,
        ];
        // Head layout: [0:addr, 1:str, 2:str, 3:bytes, 4:bytes32, 5:str, 6:str, 7:str, 8:bytes]
        let head_bytes = 9 * 32usize;
        for idx in 0..3 {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&((head_bytes + tail.len()) as u64).to_be_bytes());
            head.extend_from_slice(&off);
            push_dyn(&mut tail, dyn_items[idx]);
        }
        head.extend_from_slice(&ed32);
        for idx in 3..7 {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&((head_bytes + tail.len()) as u64).to_be_bytes());
            head.extend_from_slice(&off);
            push_dyn(&mut tail, dyn_items[idx]);
        }
        init_cd.extend_from_slice(&head);
        init_cd.extend_from_slice(&tail);
        mock::transact_as(sess_eoa, alice_id, &init_cd).unwrap();

        // SessionDelegate works seamlessly for games/apps (`isOwnerDevice == true` & normal `execute`)
        let mut chk_dev = Vec::from(&selector("isOwnerDevice(address)")[..]);
        chk_dev.extend_from_slice(&w_sess);
        let is_dev_out = mock::transact_as(sess_eoa, alice_id, &chk_dev).unwrap();
        assert_eq!(is_dev_out[31], 1);

        let sub_cd = selector("ping()");
        let build_eoa_exec = |tgt: [u8; 20], inner: &[u8]| -> Vec<u8> {
            let mut cd = Vec::from(&selector("execute(address,bytes)")[..]);
            let mut wt = [0u8; 32];
            wt[12..32].copy_from_slice(&tgt);
            cd.extend_from_slice(&wt);
            let mut off = [0u8; 32];
            off[31] = 64;
            cd.extend_from_slice(&off);
            push_dyn(&mut cd, inner);
            cd
        };
        let ping_out = mock::transact_as(sess_eoa, alice_id, &build_eoa_exec(target_hps, &sub_cd)).unwrap();
        assert_eq!(&ping_out[12..32], &alice_id);

        // 2. PRIVILEGE-ESCALATION BLOCKS: Hot SessionDelegate CANNOT self-call or mutate custody!
        let mut fake_xfer = Vec::from(&selector("transferOwnership(address)")[..]);
        fake_xfer.extend_from_slice(&w_sess);
        assert_eq!(
            mock::transact_as(sess_eoa, alice_id, &fake_xfer),
            Err(ERR_PASSKEY_CUSTODY_LOCKED)
        );
        assert_eq!(
            mock::transact_as(sess_eoa, alice_id, &build_eoa_exec(alice_id, &fake_xfer)),
            Err(ERR_SELF_CALL_FORBIDDEN)
        );

        // Helper to sign W3C WebAuthn assertion
        let sign_webauthn =
            |sk_seed: &[u8; 32], rp_h: [u8; 32], flags: u8, sign_cnt: u32, chal: &[u8; 32], json_override: Option<Vec<u8>>|
             -> ([u8; 37], Vec<u8>, [u8; 64]) {
                let mut b64 = [0u8; 43];
                base64url_encode_32(chal, &mut b64);
                let cjson = json_override.unwrap_or_else(|| {
                    let mut v = b"{\"type\":\"webauthn.get\",\"challenge\":\"".to_vec();
                    v.extend_from_slice(&b64);
                    v.extend_from_slice(b"\",\"origin\":\"https://superlexicon.com\",\"crossOrigin\":false}");
                    v
                });
                let mut ad = [0u8; 37];
                ad[0..32].copy_from_slice(&rp_h);
                ad[32] = flags;
                ad[33..37].copy_from_slice(&sign_cnt.to_be_bytes());
                let ch = hps_sdk::crypto::sha256(&cjson);
                let mut msg = Vec::from(&ad[..]);
                msg.extend_from_slice(&ch);
                let (_, sig) =
                    hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(sk_seed, &msg)
                        .unwrap();
                (ad, cjson, sig)
            };

        let build_exec_pk = |tgt: [u8; 20], inner: &[u8], auth_d: &[u8], client_j: &[u8], sig: &[u8]| -> Vec<u8> {
            let mut cd = Vec::from(&selector("executeWithPasskey(address,bytes,bytes,bytes,bytes)")[..]);
            let mut h = Vec::new();
            let mut t = Vec::new();
            let mut wt = [0u8; 32];
            wt[12..32].copy_from_slice(&tgt);
            h.extend_from_slice(&wt);
            for d in [inner, auth_d, client_j, sig] {
                let mut off = [0u8; 32];
                off[24..32].copy_from_slice(&(5 * 32 + t.len() as u64).to_be_bytes());
                h.extend_from_slice(&off);
                push_dyn(&mut t, d);
            }
            cd.extend_from_slice(&h);
            cd.extend_from_slice(&t);
            cd
        };

        let cd_hash = hps_sdk::crypto::keccak256_host(&sub_cd);
        let mut pre0 = [0u8; 114];
        pre0[0..18].copy_from_slice(b"SLX_PASSKEY_EXEC_1");
        pre0[18..34].copy_from_slice(&chain_id);
        pre0[34..54].copy_from_slice(&alice_id);
        pre0[54..62].copy_from_slice(&0u64.to_be_bytes());
        pre0[62..82].copy_from_slice(&target_hps);
        pre0[82..114].copy_from_slice(&cd_hash);
        let chal0 = hps_sdk::crypto::sha256(&pre0);

        // 3. Reject missing UV bit (`0x01` only), wrong rpIdHash, crossOrigin:true, smuggled challenge, empty clientDataJSON
        let (ad_no_uv, cj_ok, sig_no_uv) = sign_webauthn(&seed_slot0, rp_id_hash, 0x01, 1, &chal0, None);
        assert_eq!(
            mock::transact_as(relayer_eoa, alice_id, &build_exec_pk(target_hps, &sub_cd, &ad_no_uv, &cj_ok, &sig_no_uv)),
            Err(-42)
        );
        let (ad_bad_rp, cj_rp, sig_bad_rp) = sign_webauthn(&seed_slot0, [0xEEu8; 32], 0x05, 1, &chal0, None);
        assert_eq!(
            mock::transact_as(relayer_eoa, alice_id, &build_exec_pk(target_hps, &sub_cd, &ad_bad_rp, &cj_rp, &sig_bad_rp)),
            Err(-42)
        );
        let mut b64_0 = [0u8; 43];
        base64url_encode_32(&chal0, &mut b64_0);
        let mut xorigin = b"{\"type\":\"webauthn.get\",\"challenge\":\"".to_vec();
        xorigin.extend_from_slice(&b64_0);
        xorigin.extend_from_slice(b"\",\"crossOrigin\":true}");
        let (ad_xo, cj_xo, sig_xo) = sign_webauthn(&seed_slot0, rp_id_hash, 0x05, 1, &chal0, Some(xorigin));
        assert_eq!(
            mock::transact_as(relayer_eoa, alice_id, &build_exec_pk(target_hps, &sub_cd, &ad_xo, &cj_xo, &sig_xo)),
            Err(-42)
        );
        let mut smuggled = b"{\"type\":\"webauthn.get\",\"challenge\":\"".to_vec();
        smuggled.extend_from_slice(&b64_0);
        smuggled.extend_from_slice(b"EXTRA\"}");
        let (ad_sm, cj_sm, sig_sm) = sign_webauthn(&seed_slot0, rp_id_hash, 0x05, 1, &chal0, Some(smuggled));
        assert_eq!(
            mock::transact_as(relayer_eoa, alice_id, &build_exec_pk(target_hps, &sub_cd, &ad_sm, &cj_sm, &sig_sm)),
            Err(-42)
        );
        assert_eq!(
            mock::transact_as(relayer_eoa, alice_id, &build_exec_pk(target_hps, &sub_cd, &ad_xo, &[], &sig_xo)),
            Err(-42)
        );

        // 4. Valid `UP|UV = 0x05`, `signCount = 1` succeeds and advances `passkeyNonce` & `signCount`!
        let (ad_ok, cj_ok2, sig_ok) = sign_webauthn(&seed_slot0, rp_id_hash, 0x05, 1, &chal0, None);
        let out_ok = mock::transact_as(
            relayer_eoa,
            alice_id,
            &build_exec_pk(target_hps, &sub_cd, &ad_ok, &cj_ok2, &sig_ok),
        )
        .unwrap();
        assert_eq!(&out_ok[12..32], &alice_id);

        // Cloned authenticator presenting stale `signCount = 1` on `nonce = 1` MUST fail (`-42`)!
        let mut pre1 = pre0;
        pre1[54..62].copy_from_slice(&1u64.to_be_bytes());
        let chal1 = hps_sdk::crypto::sha256(&pre1);
        let (ad_clone, cj_clone, sig_clone) = sign_webauthn(&seed_slot0, rp_id_hash, 0x05, 1, &chal1, None);
        assert_eq!(
            mock::transact_as(
                relayer_eoa,
                alice_id,
                &build_exec_pk(target_hps, &sub_cd, &ad_clone, &cj_clone, &sig_clone),
            ),
            Err(-42)
        );

        // 5. Stateless `announcePasskeyPairing` + `addPasskeyWithAssertion` (`Slot 1` + `1660B` ML-KEM seal)
        let desc1 = pack_desc(
            &pk1,
            [0xB1u8; 32],
            rp_id_hash,
            0x05, // Device-bound (`BE = 0`)
            3,    // Hardware Key (YubiKey Bio)
            b"YubiKey Bio",
            &[],
        );
        let ek_1600 = vec![0x95u8; HYBRID_KEM_EK_LEN];
        let mut ann_cd = Vec::from(&selector("announcePasskeyPairing(bytes,bytes)")[..]);
        let mut ah = Vec::new();
        let mut at = Vec::new();
        for d in [&desc1[..], &ek_1600[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(64 + at.len() as u64).to_be_bytes());
            ah.extend_from_slice(&off);
            push_dyn(&mut at, d);
        }
        ann_cd.extend_from_slice(&ah);
        ann_cd.extend_from_slice(&at);
        mock::transact_as(pair_eoa, alice_id, &ann_cd).unwrap();

        let sealed_1660 = vec![0xC3u8; HYBRID_SEALED_KEY32_LEN];
        let desc1_hash = hps_sdk::crypto::keccak256_host(&desc1);
        let seal_hash = hps_sdk::crypto::keccak256_host(&sealed_1660);
        let mut add_pre = [0u8; 145];
        add_pre[0..17].copy_from_slice(b"SLX_PASSKEY_ADD_1");
        add_pre[17..33].copy_from_slice(&chain_id);
        add_pre[33..53].copy_from_slice(&alice_id);
        add_pre[53..61].copy_from_slice(&1u64.to_be_bytes()); // nonce = 1
        add_pre[61..93].copy_from_slice(&desc1_hash);
        add_pre[93..113].copy_from_slice(&dev2_sess);
        add_pre[113..145].copy_from_slice(&seal_hash);
        let add_chal = hps_sdk::crypto::sha256(&add_pre);
        let (ad_add, cj_add, sig_add) = sign_webauthn(&seed_slot0, rp_id_hash, 0x05, 2, &add_chal, None);

        let mut add_cd = Vec::from(&selector(
            "addPasskeyWithAssertion(uint64,bytes,address,bytes,bytes,bytes,bytes)",
        )[..]);
        let mut add_h = Vec::new();
        let mut add_t = Vec::new();
        add_h.extend_from_slice(&[0u8; 32]); // authSlot = 0
        let mut off_desc = [0u8; 32];
        off_desc[24..32].copy_from_slice(&(7 * 32 + add_t.len() as u64).to_be_bytes());
        add_h.extend_from_slice(&off_desc);
        push_dyn(&mut add_t, &desc1);
        let mut w_dev2 = [0u8; 32];
        w_dev2[12..32].copy_from_slice(&dev2_sess);
        add_h.extend_from_slice(&w_dev2);
        for d in [&sealed_1660[..], &ad_add[..], &cj_add[..], &sig_add[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(7 * 32 + add_t.len() as u64).to_be_bytes());
            add_h.extend_from_slice(&off);
            push_dyn(&mut add_t, d);
        }
        add_cd.extend_from_slice(&add_h);
        add_cd.extend_from_slice(&add_t);
        let slot1_out = mock::transact_as(sess_eoa, alice_id, &add_cd).unwrap();
        assert_eq!(u64::from_be_bytes(slot1_out[24..32].try_into().unwrap()), 1);

        // 6. Lazy 1-scan `sealPasskeyPrfBackup` (`60B` AES-256-GCM(PRF)) on Slot 0
        let mut seal_pre = [0u8; 90];
        seal_pre[0..18].copy_from_slice(b"SLX_PASSKEY_SEAL_1");
        seal_pre[18..34].copy_from_slice(&chain_id);
        seal_pre[34..54].copy_from_slice(&alice_id);
        seal_pre[54..62].copy_from_slice(&2u64.to_be_bytes()); // nonce = 2
        seal_pre[62..70].copy_from_slice(&0u64.to_be_bytes()); // slot 0
        seal_pre[70..90].copy_from_slice(&sess_eoa);
        let seal_chal = hps_sdk::crypto::sha256(&seal_pre);
        let (ad_s, cj_s, sig_s) = sign_webauthn(&seed_slot0, rp_id_hash, 0x05, 3, &seal_chal, None);
        let prf_wrap60 = [0xABu8; PRF_WRAPPED_E2EE_LEN];
        let mut seal_cd = Vec::from(&selector("sealPasskeyPrfBackup(uint64,bytes,bytes,bytes,bytes)")[..]);
        let mut sh = Vec::new();
        let mut st = Vec::new();
        sh.extend_from_slice(&[0u8; 32]);
        for d in [&prf_wrap60[..], &ad_s[..], &cj_s[..], &sig_s[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(5 * 32 + st.len() as u64).to_be_bytes());
            sh.extend_from_slice(&off);
            push_dyn(&mut st, d);
        }
        seal_cd.extend_from_slice(&sh);
        seal_cd.extend_from_slice(&st);
        mock::transact_as(sess_eoa, alice_id, &seal_cd).unwrap();

        // 7. Wiped-browser 1-scan `authorizeSessionWithPasskey` using Slot 1 + replay rejection
        let exp_blk = 550u64;
        let mut login_pre = [0u8; 64];
        login_pre[0..19].copy_from_slice(b"SLX_PASSKEY_LOGIN_1");
        login_pre[19..35].copy_from_slice(&chain_id);
        login_pre[35..55].copy_from_slice(&wiped_sess);
        login_pre[55] = 1u8;
        login_pre[56..64].copy_from_slice(&exp_blk.to_be_bytes());
        let login_chal = hps_sdk::crypto::sha256(&login_pre);
        let (ad_l, cj_l, sig_l) = sign_webauthn(&seed_slot1, rp_id_hash, 0x05, 0, &login_chal, None);

        let mut login_cd = Vec::from(&selector(
            "authorizeSessionWithPasskey(uint64,address,bool,uint64,bytes,bytes,bytes)",
        )[..]);
        let mut lh = Vec::new();
        let mut lt = Vec::new();
        let mut w_auto = [0u8; 32];
        w_auto[31] = 0xFF; // auto-match across active slots
        lh.extend_from_slice(&w_auto);
        let mut w_ws = [0u8; 32];
        w_ws[12..32].copy_from_slice(&wiped_sess);
        lh.extend_from_slice(&w_ws);
        let mut w_allow = [0u8; 32];
        w_allow[31] = 1;
        lh.extend_from_slice(&w_allow);
        let mut w_exp = [0u8; 32];
        w_exp[24..32].copy_from_slice(&exp_blk.to_be_bytes());
        lh.extend_from_slice(&w_exp);
        for d in [&ad_l[..], &cj_l[..], &sig_l[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(7 * 32 + lt.len() as u64).to_be_bytes());
            lh.extend_from_slice(&off);
            push_dyn(&mut lt, d);
        }
        login_cd.extend_from_slice(&lh);
        login_cd.extend_from_slice(&lt);
        let matched_out = mock::transact_as(wiped_sess, alice_id, &login_cd).unwrap();
        assert_eq!(u64::from_be_bytes(matched_out[24..32].try_into().unwrap()), 1);
        // Replay of exact same login assertion MUST be rejected (`-42`)
        assert_eq!(mock::transact_as(wiped_sess, alice_id, &login_cd), Err(-42));

        // 8. `STATICCALL`-safe `verifyPasskeyAssertion` (used by `AccountingLedger`)
        let ext_chal = hps_sdk::crypto::sha256(b"SLX_TREASURY_UNLOCK_TEST");
        let (ad_v, cj_v, sig_v) = sign_webauthn(&seed_slot1, rp_id_hash, 0x05, 0, &ext_chal, None);
        let mut ver_cd = Vec::from(&selector(
            "verifyPasskeyAssertion(uint64,bytes32,bytes,bytes,bytes)",
        )[..]);
        let mut vh = Vec::new();
        let mut vt = Vec::new();
        let mut w_s1 = [0u8; 32];
        w_s1[31] = 1;
        vh.extend_from_slice(&w_s1);
        vh.extend_from_slice(&ext_chal);
        for d in [&ad_v[..], &cj_v[..], &sig_v[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(5 * 32 + vt.len() as u64).to_be_bytes());
            vh.extend_from_slice(&off);
            push_dyn(&mut vt, d);
        }
        ver_cd.extend_from_slice(&vh);
        ver_cd.extend_from_slice(&vt);
        let ver_out = mock::transact_as(relayer_eoa, alice_id, &ver_cd).unwrap();
        assert_eq!(ver_out[31], 1);

        // 9. Remove Slot 1 via Slot 0 assertion, then verify removing last surviving Slot 0 is blocked (`-33`)
        let empty_hash = hps_sdk::crypto::keccak256_host(&[]);
        let mut rem_pre = [0u8; 188];
        rem_pre[0..20].copy_from_slice(b"SLX_PASSKEY_REMOVE_1");
        rem_pre[20..36].copy_from_slice(&chain_id);
        rem_pre[36..56].copy_from_slice(&alice_id);
        rem_pre[56..64].copy_from_slice(&3u64.to_be_bytes()); // nonce = 3
        rem_pre[64..72].copy_from_slice(&1u64.to_be_bytes()); // targetSlot = 1
        rem_pre[72..92].copy_from_slice(&dev2_sess);
        rem_pre[92..124].copy_from_slice(&empty_hash);
        rem_pre[124..156].copy_from_slice(&[0u8; 32]);
        rem_pre[156..188].copy_from_slice(&empty_hash);
        let rem_chal = hps_sdk::crypto::sha256(&rem_pre);
        let (ad_r, cj_r, sig_r) = sign_webauthn(&seed_slot0, rp_id_hash, 0x05, 4, &rem_chal, None);

        let mut rem_cd = Vec::from(&selector(
            "removePasskeyWithAssertion(uint64,uint64,address,bytes,bytes32,bytes,bytes,bytes,bytes)",
        )[..]);
        let mut rh = Vec::new();
        let mut rt = Vec::new();
        rh.extend_from_slice(&[0u8; 32]); // authSlot = 0
        rh.extend_from_slice(&w_s1); // targetSlot = 1
        rh.extend_from_slice(&w_dev2);
        let mut off_empty1 = [0u8; 32];
        off_empty1[24..32].copy_from_slice(&(9 * 32 + rt.len() as u64).to_be_bytes());
        rh.extend_from_slice(&off_empty1);
        push_dyn(&mut rt, &[]);
        rh.extend_from_slice(&[0u8; 32]); // newEd32 = 0
        for d in [&[][..], &ad_r[..], &cj_r[..], &sig_r[..]] {
            let mut off = [0u8; 32];
            off[24..32].copy_from_slice(&(9 * 32 + rt.len() as u64).to_be_bytes());
            rh.extend_from_slice(&off);
            push_dyn(&mut rt, d);
        }
        rem_cd.extend_from_slice(&rh);
        rem_cd.extend_from_slice(&rt);
        mock::transact_as(sess_eoa, alice_id, &rem_cd).unwrap();

        let cnt_out = mock::transact_as(sess_eoa, alice_id, &selector("activePasskeyCount()")).unwrap();
        assert_eq!(u64::from_be_bytes(cnt_out[24..32].try_into().unwrap()), 1);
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

        // 2. Single-key v7 `addPasskeyWithAssertion` MUST revert with `ERR_DUAL_AUTH_REQUIRED (-46)`!
        let mut v7_add = Vec::from(&selector(
            "addPasskeyWithAssertion(uint64,bytes,address,bytes,bytes,bytes,bytes)",
        )[..]);
        v7_add.extend_from_slice(&[0u8; 7 * 32]);
        assert_eq!(
            mock::transact_as(sess1, alice_id, &v7_add),
            Err(ERR_DUAL_AUTH_REQUIRED)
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
}
