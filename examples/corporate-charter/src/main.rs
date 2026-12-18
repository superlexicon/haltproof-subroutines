//! Corporate Charter **Haltproof Subroutine (HPS)** built with `hps-sdk`.
//!
//! Pure constitutional & corporate governance root of trust for an institutional entity:
//! 1. **Ratification Lifecycle State**: Starts in `CHARTER_STATE_PENDING_RATIFICATION (1)` upon
//!    construction (`initialize` or `initializeWithGovernance`). All non-ratification governance
//!    mutations and sibling-module operations remain inactive until the **First Shareholder Resolution**
//!    (`activateCharter(address)`) transitions the Charter to `CHARTER_STATE_ACTIVE (2)`.
//! 2. **Authorized Share Capital Structure (Option 4A)**: Stores authorized `ShareClassSpec`s
//!    (share `AssetLedger` address, `votesPerShare`, and `conversionNumer / conversionDenom` to
//!    Common Shares) and computes cross-class `shareholderVotingPower` & `convertedCommonTotals`.
//! 3. **Corporate Organs & Pre-Defined Roles**: Manages the Board of Directors (`addDirector`,
//!    `removeDirector`) and organizational roles (`defineRole`, `grantRole`, `revokeRole`, `hasRole`),
//!    supporting roles defined at construction with `0` initial members.
//! 4. **Bylaw Policies & Scoped Per-Function Authority Matrix**: Stores sequential/weighted/role-backed
//!    `PolicySpec`s and maps `(targetHps, fnSelector) -> policyId` (`setFunctionAuth` / `getFunctionAuth`)
//!    both for `CorporateCharter` itself and for attached company subroutines (`ShareCapital`,
//!    `ProductLedger`, `AccountingLedger`, `AssetLedger`).
//! 5. **Authorized Company Module Registry**: Tracks governed module capabilities
//!    (`authorizeModule` / `isAuthorizedModule`, e.g. `CAP_EQUITY_SETTLEMENT` for `ShareCapital`,
//!    `CAP_MERCHANT_PAYMENT` for `ProductLedger`) so pinned `AssetLedger` and `Authorization`
//!    instances preserve single-Charter pinning without commingling operational state into the Charter.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::{
    company_group_channel_hash, compute_sha_doc_hash, is_confusable_superlexicon_name,
    query_sovereign_charter, require_approved_hfs_code_hash, require_provisioned_or_valid_identity,
    require_valid_authorization_hps, require_valid_identity, verify_and_consume_auth,
    verify_direct_single_actor_quorum, ActionHasher, AuthorizedModuleSpec, FunctionAuthRule,
    PolicySpec, ShareClassSpec, StageSpec, ACTION_ACTIVATE_CHARTER, ACTION_ADD_DIRECTOR,
    ACTION_AUTHORIZE_MODULE, ACTION_DEFINE_ROLE, ACTION_EXEC_CORP_IDENTITY,
    ACTION_GRANT_AUDITOR_KEY, ACTION_GRANT_ROLE, ACTION_REGISTER_SHARE_CLASS,
    ACTION_REMOVE_DIRECTOR, ACTION_REVOKE_ROLE, ACTION_ROTATE_AUDIT_KEY,
    ACTION_SET_ACCOUNTING_LEDGER, ACTION_SET_FUNCTION_AUTH, ACTION_SET_TREASURY,
    CAP_EQUITY_SETTLEMENT, CAP_IFRS_RECORDER, CAP_MERCHANT_PAYMENT, CHARTER_STATE_ACTIVE,
    CHARTER_STATE_PENDING_RATIFICATION, CHARTER_STATE_UNINITIALIZED, ERR_CHARTER_ALREADY_ACTIVE,
    ERR_CHARTER_MISMATCH, ERR_CHARTER_NOT_ACTIVE, ERR_DIRECTOR_CONSENT_REQUIRED,
    ERR_FUNCTION_AUTH_NOT_SET, ERR_GOVERNANCE_DOWNGRADE, ERR_MESSAGING_NOT_CONFIGURED,
    ERR_NOT_ACTIVE_DIRECTOR, ERR_NOT_EXISTING_SHAREHOLDER, ERR_NOT_SUBGROUP_MEMBER,
    ERR_NO_BIDS_IN_STAGE, ERR_POLICY_INVALID, ERR_RESERVED_ENTITY_NAME,
    ERR_RESERVED_GOVERNANCE_ROLE, ERR_ROLE_NOT_DEFINED, ERR_SHA_SIGNATURE_REQUIRED,
    ERR_STALE_CAPITAL_SNAPSHOT, ERR_SUBGROUP_ALREADY_EXISTS, ERR_SUBGROUP_NOT_FOUND,
    ERR_UNAUTHORIZED_MODULE, HFS_TYPE_CORPORATE_SOCIAL_GROUP, HFS_TYPE_IFRS_LEDGER,
    HFS_TYPE_PRODUCT_LEDGER, HFS_TYPE_SHARE_CAPITAL, MAX_AUTHORIZED_MODULES, MAX_DEFINED_ROLES,
    MAX_ENCODED_POLICY_BYTES, MAX_MEMBERS_PER_STAGE, MAX_SHARE_CLASSES, POLICY_BANK_ORACLE,
    POLICY_BOARD_RESOLUTION, POLICY_FIRST_SHAREHOLDER_RESOLUTION, POLICY_PRODUCT_MANAGEMENT,
    POLICY_SHAREHOLDER_SUPERMAJORITY, POLICY_SHARE_ISSUANCE_AUCTION,
    POLICY_SHARE_TRANSFER_AUCTION, POLICY_SUPER_GOVERNANCE, ROLE_BANK_ORACLE, ROLE_CEO,
    ROLE_CHIEF_ACCOUNTANT, ROLE_COO, ROLE_CTO, ROLE_DATA_ROOM_ADMIN, ROLE_DIRECTOR,
    ROLE_PRODUCT_MANAGER, ROLE_SHAREHOLDER, ROLE_TREASURY_MANAGER, SUBGROUP_ALL_MEMBERS,
};
use hps_sdk::keccak::keccak256;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::vrf::IDENTITY_POINT_BYTES;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

const CHARTER_INITIALIZED: [u8; 32] = event_topic("CharterInitialized(address,uint64)");
const CHARTER_ACTIVATED: [u8; 32] = event_topic("CharterActivated(address,address,uint64)");
const POLICY_SET: [u8; 32] = event_topic("PolicySet(address,bytes32,uint64,uint64)");
const POLICY_DEACTIVATED: [u8; 32] = event_topic("PolicyDeactivated(address,bytes32)");
const DIRECTOR_ADDED: [u8; 32] = event_topic("DirectorAdded(address,uint64,address)");
const DIRECTOR_REMOVED: [u8; 32] = event_topic("DirectorRemoved(address,uint64,address)");
const DIRECTOR_CONSENTED: [u8; 32] = event_topic("DirectorConsented(address,uint64)");
const DIRECTOR_PENDING_CONSENT: [u8; 32] =
    event_topic("DirectorPendingConsent(address,address,uint64)");
const ROLE_DEFINED: [u8; 32] = event_topic("RoleDefined(bytes32,address,uint64)");
const ROLE_GRANTED: [u8; 32] = event_topic("RoleGranted(bytes32,address,address,uint64)");
const ROLE_REVOKED: [u8; 32] = event_topic("RoleRevoked(bytes32,address,address,uint64)");
const FUNCTION_AUTH_UPDATED: [u8; 32] =
    event_topic("FunctionAuthUpdated(address,bytes4,bytes32,bytes32)");
const MODULE_AUTHORIZED: [u8; 32] = event_topic("ModuleAuthorized(address,bytes32,bool,address)");
const SHARE_CLASS_REGISTERED: [u8; 32] =
    event_topic("ShareClassRegistered(address,uint64,uint64,uint64)");
const TREASURY_UPDATED: [u8; 32] = event_topic("TreasuryAccountUpdated(address,address)");
const ACCOUNTING_LEDGER_SET: [u8; 32] =
    event_topic("AccountingLedgerPinned(address,address,address)");
const AUDIT_EPOCH_ROTATED: [u8; 32] =
    event_topic("AuditEpochRotated(uint64,bytes32,address)");
const AUDIT_OFFICER_WRAPPED: [u8; 32] =
    event_topic("AuditKeyWrappedForOfficer(uint64,address,address)");
const AUDITOR_KEY_GRANTED: [u8; 32] =
    event_topic("AuditorCategoryKeyGranted(uint64,bytes32,address,bytes32)");
const ENTITY_CONFIGURED: [u8; 32] =
    event_topic("EntityProfileConfigured(address,bytes32,bool)");
const COMPANY_GROUP_SYNCED: [u8; 32] =
    event_topic("CompanySocialGroupSynced(bytes32,uint64)");
const COMPANY_SUBGROUP_CREATED: [u8; 32] =
    event_topic("CompanySubgroupCreated(bytes32,bytes32,address)");
const COMPANY_SUBGROUP_MEMBER_ADDED: [u8; 32] =
    event_topic("CompanySubgroupMemberAdded(bytes32,address,address)");
const COMPANY_SUBGROUP_MEMBER_REMOVED: [u8; 32] =
    event_topic("CompanySubgroupMemberRemoved(bytes32,address,address)");
const COMPANY_GROUP_MESSAGE_POSTED: [u8; 32] =
    event_topic("CompanyGroupMessagePosted(bytes32,bytes32,address)");
const CORP_IDENTITY_EXECUTED: [u8; 32] =
    event_topic("CorporateIdentityExecuted(address,address,address,uint64)");

const MAX_CORP_FWD_BUF: usize = 32768;
static mut CORP_FWD_BUF: [u8; MAX_CORP_FWD_BUF] = [0u8; MAX_CORP_FWD_BUF];

const KEY_CORP_IDENTITY: &[u8] = b"chr:corp_id";

const TAG_SET_POLICY: [u8; 32] = keccak256(b"CHARTER_SET_POLICY");
const TAG_DEACTIVATE_POLICY: [u8; 32] = keccak256(b"CHARTER_DEACTIVATE_POLICY");

const SEL_ACTIVATE_CHARTER: [u8; 4] = selector("activateCharter(address)");
const SEL_SET_FUNCTION_AUTH: [u8; 4] =
    selector("setFunctionAuth(address,bytes4,bytes32,address)");
const SEL_AUTHORIZE_MODULE: [u8; 4] =
    selector("authorizeModule(address,bytes32,bool,address)");
const SEL_DEFINE_ROLE: [u8; 4] = selector("defineRole(bytes32,address)");
const SEL_SET_POLICY: [u8; 4] = selector("setPolicy(address,bytes32,bytes,address)");
const SEL_DEACTIVATE_POLICY: [u8; 4] = selector("deactivatePolicy(address,bytes32,address)");
const SEL_ADD_DIRECTOR: [u8; 4] = selector("addDirector(address,address)");
const SEL_REMOVE_DIRECTOR: [u8; 4] = selector("removeDirector(address,address)");
const SEL_GRANT_ROLE: [u8; 4] = selector("grantRole(bytes32,address,address)");
const SEL_REVOKE_ROLE: [u8; 4] = selector("revokeRole(bytes32,address,address)");
const SEL_REGISTER_SHARE_CLASS: [u8; 4] =
    selector("registerShareClass(address,uint64,uint64,uint64,address)");
const SEL_SET_TREASURY: [u8; 4] = selector("setTreasuryAccount(address,address)");
const SEL_SET_ACCOUNTING_LEDGER: [u8; 4] =
    selector("setAccountingLedger(address,address,address)");
const SEL_ROTATE_AUDIT_EPOCH: [u8; 4] =
    selector("initOrRotateAuditEpoch(bytes32,bytes,address)");
const SEL_GRANT_AUDITOR_KEY: [u8; 4] =
    selector("grantAuditorCategoryKey(uint64,bytes32,bytes32,address,bytes,address)");

const KEY_INIT: &[u8] = b"chr:init";
const KEY_STATE: &[u8] = b"chr:state";
const KEY_ACTIVATED_BLOCK: &[u8] = b"chr:act_blk";
const KEY_ACTIVATION_AUTH: &[u8] = b"chr:act_auth";
const KEY_DEFINED_ROLES_COUNT: &[u8] = b"chr:role_cnt";
const KEY_REGISTRY: &[u8] = b"chr:reg";
const KEY_INITIALIZER: &[u8] = b"chr:init_by";
const KEY_TREASURY: &[u8] = b"chr:treasury";
const KEY_ACCOUNTING_LEDGER: &[u8] = b"chr:acc_led";
const KEY_HFS_REGISTRY: &[u8] = b"chr:hfs_reg";
const KEY_EQ_SETTLEMENT_MOD: &[u8] = b"chr:eq_mod";
const KEY_DIRECTORS_BLOB: &[u8] = b"chr:directors";
const KEY_PENDING_DIRECTORS_BLOB: &[u8] = b"chr:dpend_list";
const KEY_BOARD_EXPIRY: &[u8] = b"chr:board_exp";
const KEY_SHARE_CLASSES_BLOB: &[u8] = b"chr:sh_classes";
const KEY_AUDIT_EPOCH: &[u8] = b"chr:aud:ep";
const KEY_AUD_GRANT_CNT: &[u8] = b"chr:aud:gcnt";
const KEY_ENTITY_NAME: &[u8] = b"chr:ent:name";
const KEY_ENTITY_JURISDICTION: &[u8] = b"chr:ent:jur";
const KEY_ENTITY_REG_ID: &[u8] = b"chr:ent:regid";
const KEY_SOVEREIGN_SEALED: &[u8] = b"chr:sov_slx";
const KEY_MESSAGING_HPS: &[u8] = b"chr:msg_hps";
const KEY_ALL_GROUP_INIT: &[u8] = b"chr:sgrp:all_init";
const KEY_SUBGROUP_CNT: &[u8] = b"chr:sgrp:cnt";
const MAX_AUDIT_ENVELOPE_BYTES: usize = 256;
const MAX_IAS24_INSIDERS: usize = 64;
const MAX_ENTITY_NAME_LEN: usize = 96;
const MAX_JURISDICTION_LEN: usize = 48;
const MAX_REG_ID_LEN: usize = 48;
const MAX_COMPANY_SUBGROUPS: usize = 32;
const MAX_SUBGROUP_MEMBERS: usize = 64;
const MAX_SUBGROUP_LABEL_LEN: usize = 64;
const MAX_SOCIAL_MSG_LEN: usize = 4096;

hps_entry! {
    "initialize(address,bytes)"                                                 => handle_initialize,
    "initializeWithGovernance(address,bytes,bytes,bytes,bytes)"                 => handle_initialize_with_governance_5,
    "initializeWithGovernance(address,bytes,bytes,bytes,bytes,bytes)"           => handle_initialize_with_governance_6,
    "initializeEntityWithGovernance(address,string,string,string,address,address,bytes,bytes,bytes,bytes,bytes)" => handle_initialize_entity_with_governance,
    "configureEntityAndSocial(string,string,string,address,address)"            => handle_configure_entity_and_social,
    "setRegistrationId(string)"                                                 => handle_set_registration_id,
    "entityProfile()"                                                           => handle_entity_profile,
    "isSovereignSuperlexicon()"                                                 => handle_is_sovereign_superlexicon,
    "messagingHps()"                                                            => handle_messaging_hps,
    "companyGroupChannelHash(bytes32)"                                          => handle_company_group_channel_hash,
    "syncCompanySocialGroup()"                                                  => handle_sync_company_social_group,
    "isCompanySocialMember(address)"                                            => handle_is_company_social_member,
    "createCompanySubgroup(bytes32,string,bytes)"                               => handle_create_company_subgroup,
    "addSubgroupMember(bytes32,address)"                                        => handle_add_subgroup_member,
    "removeSubgroupMember(bytes32,address)"                                     => handle_remove_subgroup_member,
    "isSubgroupMember(bytes32,address)"                                         => handle_is_subgroup_member,
    "isSubgroupAuthorizedActor(bytes32,address)"                                => handle_is_subgroup_authorized_actor,
    "postCompanyGroupMessage(bytes32,bytes)"                                    => handle_post_company_group_message,
    "getCompanySocialOverview(address)"                                         => handle_get_company_social_overview,
    "activateCharter(address)"                                                  => handle_activate_charter,
    "state()"                                                                   => handle_state,
    "isActive()"                                                                => handle_is_active,
    "isValid()"                                                                 => handle_is_active,
    "activatedAtBlock()"                                                        => handle_activated_at_block,
    "setFunctionAuth(address,bytes4,bytes32,address)"                           => handle_set_function_auth,
    "getFunctionAuth(address,bytes4)"                                           => handle_get_function_auth,
    "authorizeModule(address,bytes32,bool,address)"                             => handle_authorize_module,
    "isAuthorizedModule(address,bytes32)"                                       => handle_is_authorized_module,
    "defineRole(bytes32,address)"                                               => handle_define_role,
    "isRoleDefined(bytes32)"                                                    => handle_is_role_defined,
    "definedRoleCount()"                                                        => handle_defined_role_count,
    "definedRoleAt(uint64)"                                                     => handle_defined_role_at,
    "setPolicy(address,bytes32,bytes,address)"                                  => handle_set_policy,
    "deactivatePolicy(address,bytes32,address)"                                 => handle_deactivate_policy,
    "addDirector(address,address)"                                              => handle_add_director,
    "removeDirector(address,address)"                                           => handle_remove_director,
    "consentToDirectorship()"                                                   => handle_consent_to_directorship,
    "hasDirectorConsented(address)"                                             => handle_has_director_consented,
    "allDirectorsConsented()"                                                   => handle_all_directors_consented,
    "unconsentedDirectorCount()"                                                => handle_unconsented_director_count,
    "isDirector(address)"                                                       => handle_is_director,
    "directorCount()"                                                           => handle_director_count,
    "directorAt(uint64)"                                                        => handle_director_at,
    "isPendingDirector(address)"                                                => handle_is_pending_director,
    "pendingDirectorCount()"                                                    => handle_pending_director_count,
    "pendingDirectorAt(uint64)"                                                 => handle_pending_director_at,
    "grantRole(bytes32,address,address)"                                        => handle_grant_role,
    "revokeRole(bytes32,address,address)"                                       => handle_revoke_role,
    "hasRole(bytes32,address)"                                                  => handle_has_role,
    "roleMemberCount(bytes32)"                                                  => handle_role_member_count,
    "roleMemberAt(bytes32,uint64)"                                              => handle_role_member_at,
    "registerShareClass(address,uint64,uint64,uint64,address)"                  => handle_register_share_class,
    "moduleEnsureShareClass(address,uint64,uint64,uint64)"                      => handle_module_ensure_share_class,
    "moduleSetShareClassLabel(address,bytes32)"                                 => handle_module_set_share_class_label,
    "shareClassLabel(address)"                                                  => handle_share_class_label,
    "moduleRecordShareholdersAgreement(address,bytes32)"                        => handle_module_record_sha,
    "signShareholdersAgreement(bytes32)"                                        => handle_sign_sha_direct,
    "hasSignedShareholdersAgreement(address)"                                   => handle_has_signed_sha,
    "shaDocumentHash()"                                                         => handle_sha_document_hash,
    "treasuryAccount()"                                                         => handle_treasury_account,
    "bindCorporateIdentity(address)"                                            => handle_bind_corporate_identity,
    "corporateIdentity()"                                                       => handle_corporate_identity,
    "executeAsCorporateIdentity(address,bytes,address)"                         => handle_execute_as_corporate_identity,
    "executeBatchAsCorporateIdentity(bytes,address)"                            => handle_execute_batch_as_corporate_identity,
    "hashExecuteAsCorporateIdentity(address,bytes)"                             => handle_hash_execute_as_corporate_identity,
    "hashExecuteBatchAsCorporateIdentity(bytes)"                                => handle_hash_execute_batch_as_corporate_identity,
    "setCorporateOfficerKeySeal(address,bytes)"                                 => handle_set_corporate_officer_key_seal,
    "setTreasuryAccount(address,address)"                                       => handle_set_treasury_account,
    "hashSetTreasuryAccount(address)"                                           => handle_hash_set_treasury_account,
    "accountingLedger()"                                                        => handle_accounting_ledger,
    "hfsRegistry()"                                                             => handle_hfs_registry,
    "setAccountingLedger(address,address,address)"                              => handle_set_accounting_ledger,
    "hashSetAccountingLedger(address,address)"                                  => handle_hash_set_accounting_ledger,
    "equitySettlementModule()"                                                  => handle_equity_settlement_module,
    "getShareClassByLedger(address)"                                            => handle_get_share_class_by_ledger,
    "shareClassCount()"                                                         => handle_share_class_count,
    "getShareClass(uint64)"                                                     => handle_get_share_class,
    "shareholderVotingPower(address)"                                           => handle_shareholder_voting_power,
    "convertedCommonTotals(address)"                                            => handle_converted_common_totals,
    "getPolicyRaw(address,bytes32)"                                             => handle_get_policy_raw,
    "hasPolicy(address,bytes32)"                                                => handle_has_policy,
    "validateCapitalProcessAuth(address)"                                       => handle_validate_capital_process_auth,
    "identityRegistry()"                                                        => handle_identity_registry,
    "hashActivateCharter()"                                                     => handle_hash_activate_charter,
    "hashSetFunctionAuth(address,bytes4,bytes32)"                               => handle_hash_set_function_auth,
    "hashAuthorizeModule(address,bytes32,bool)"                                 => handle_hash_authorize_module,
    "hashDefineRole(bytes32)"                                                   => handle_hash_define_role,
    "hashSetPolicy(address,bytes32,bytes)"                                      => handle_hash_set_policy,
    "hashDeactivatePolicy(address,bytes32)"                                     => handle_hash_deactivate_policy,
    "hashAddDirector(address)"                                                  => handle_hash_add_director,
    "hashRemoveDirector(address)"                                               => handle_hash_remove_director,
    "hashGrantRole(bytes32,address)"                                            => handle_hash_grant_role,
    "hashRevokeRole(bytes32,address)"                                           => handle_hash_revoke_role,
    "hashRegisterShareClass(address,uint64,uint64,uint64)"                      => handle_hash_register_share_class,
    "initOrRotateAuditEpoch(bytes32,bytes,address)"                             => handle_init_or_rotate_audit_epoch,
    "wrapAuditKeyForOfficer(uint64,address,bytes)"                              => handle_wrap_audit_key_for_officer,
    "grantAuditorCategoryKey(uint64,bytes32,bytes32,address,bytes,address)"     => handle_grant_auditor_category_key,
    "revokeAuditorCategoryKey(uint64,address)"                                  => handle_revoke_auditor_category_key,
    "getAuditEpochState()"                                                      => handle_get_audit_epoch_state,
    "getAuditPubKey(uint64)"                                                    => handle_get_audit_pubkey,
    "getOfficerAuditEnvelope(uint64,address)"                                   => handle_get_officer_audit_envelope,
    "getAuditorGrantsSlice(uint64,uint64)"                                      => handle_get_auditor_grants_slice,
    "getIas24InsiderEdPubKeys()"                                                => handle_get_ias24_insider_ed_pubkeys,
    "hashRotateAuditEpoch(bytes32,bytes)"                                       => handle_hash_rotate_audit_epoch,
    "hashGrantAuditorCategoryKey(uint64,bytes32,bytes32,address,bytes)"         => handle_hash_grant_auditor_category_key,
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

fn policy_key(target_hps: &[u8; 20], policy_id: &[u8; 32]) -> KeyBuilder<64> {
    KeyBuilder::<64>::new()
        .push(b"pol:")
        .push(target_hps)
        .push(policy_id)
}

fn fn_auth_key(target_hps: &[u8; 20], fn_selector: &[u8; 4]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new()
        .push(b"fnau:")
        .push(target_hps)
        .push(fn_selector)
}

fn fn_auth_explicit_key(target_hps: &[u8; 20], fn_selector: &[u8; 4]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new()
        .push(b"fnex:")
        .push(target_hps)
        .push(fn_selector)
}

fn module_auth_key(module_hps: &[u8; 20], capability: &[u8; 32]) -> KeyBuilder<64> {
    KeyBuilder::<64>::new()
        .push(b"mod:")
        .push(module_hps)
        .push(capability)
}

fn module_configured_key(module_hps: &[u8; 20], capability: &[u8; 32]) -> KeyBuilder<64> {
    KeyBuilder::<64>::new()
        .push(b"mcfg:")
        .push(module_hps)
        .push(capability)
}

fn normalize_target(target_hps: &[u8; 20], me: &[u8; 20]) -> [u8; 20] {
    if target_hps == me {
        [0u8; 20]
    } else {
        *target_hps
    }
}

fn store_function_auth(
    target_hps: &[u8; 20],
    fn_selector: &[u8; 4],
    policy_id: &[u8; 32],
    explicit: bool,
) {
    let me = context::self_address();
    let norm = normalize_target(target_hps, &me);
    storage::set(fn_auth_key(&norm, fn_selector).as_slice(), policy_id);
    if explicit {
        storage::set_u64(fn_auth_explicit_key(&norm, fn_selector).as_slice(), 1);
    }
}

fn is_fn_auth_explicit(target_hps: &[u8; 20], fn_selector: &[u8; 4]) -> bool {
    let me = context::self_address();
    let norm = normalize_target(target_hps, &me);
    storage::get_u64(fn_auth_explicit_key(&norm, fn_selector).as_slice()) == 1
}

fn get_function_auth(target_hps: &[u8; 20], fn_selector: &[u8; 4]) -> Option<[u8; 32]> {
    let me = context::self_address();
    let norm = normalize_target(target_hps, &me);
    if let Some(p) = storage::get_bytes32(fn_auth_key(&norm, fn_selector).as_slice()) {
        if p != [0u8; 32] {
            return Some(p);
        }
    }
    if norm != [0u8; 20] {
        if let Some(p) = storage::get_bytes32(fn_auth_key(&[0u8; 20], fn_selector).as_slice()) {
            if p != [0u8; 32] {
                return Some(p);
            }
        }
    }
    None
}

fn require_charter_function_auth(fn_selector: &[u8; 4]) -> Result<[u8; 32], i32> {
    get_function_auth(&[0u8; 20], fn_selector).ok_or(ERR_FUNCTION_AUTH_NOT_SET)
}

fn policy_exists_for(target_hps: &[u8; 20], policy_id: &[u8; 32]) -> bool {
    if *policy_id == [0u8; 32] {
        return false;
    }
    storage::exists(policy_key(target_hps, policy_id).as_slice())
        || (*target_hps != [0u8; 20]
            && storage::exists(policy_key(&[0u8; 20], policy_id).as_slice()))
}

fn role_defined_key(role_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"rdef:").push(role_id)
}

fn defined_role_at_key(idx: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"ridx:").push_u64_be(idx)
}

fn role_members_key(role_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"rmem:").push(role_id)
}

fn role_has_key(role_id: &[u8; 32], account: &[u8; 20]) -> KeyBuilder<64> {
    KeyBuilder::<64>::new()
        .push(b"rhas:")
        .push(role_id)
        .push(account)
}

fn is_role_defined(role_id: &[u8; 32]) -> bool {
    *role_id != [0u8; 32] && storage::get_u64(role_defined_key(role_id).as_slice()) == 1
}

fn validate_and_verify_spec_cached(
    registry: &[u8; 20],
    raw_spec: &[u8],
    verified: &mut [[u8; 20]; MAX_MEMBERS_PER_STAGE],
    verified_len: &mut usize,
) -> Result<PolicySpec, i32> {
    if raw_spec.is_empty() || raw_spec.len() > MAX_ENCODED_POLICY_BYTES {
        return Err(ERR_POLICY_INVALID);
    }
    let spec = PolicySpec::decode(raw_spec).ok_or(ERR_POLICY_INVALID)?;
    let mut s = 0;
    while s < spec.stage_count {
        let st = &spec.stages[s];
        let mut m = 0;
        while m < st.member_count {
            let id = &st.members[m].identity;
            let mut seen = false;
            let mut k = 0;
            while k < *verified_len {
                if &verified[k] == id {
                    seen = true;
                    break;
                }
                k += 1;
            }
            if !seen {
                if storage::get_u64(KEY_INIT) == 0 {
                    require_provisioned_or_valid_identity(registry, id)?;
                } else {
                    require_valid_identity(registry, id)?;
                }
                if *verified_len < MAX_MEMBERS_PER_STAGE {
                    verified[*verified_len] = *id;
                    *verified_len += 1;
                }
            }
            m += 1;
        }
        // Every role required by any stage MUST already be defined in this CorporateCharter
        let mut r = 0;
        while r < st.role_count {
            if !is_role_defined(&st.roles[r].role_id) {
                return Err(ERR_ROLE_NOT_DEFINED);
            }
            r += 1;
        }
        s += 1;
    }
    Ok(spec)
}

fn validate_and_verify_spec(registry: &[u8; 20], raw_spec: &[u8]) -> Result<PolicySpec, i32> {
    let mut verified = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let mut verified_len = 0usize;
    validate_and_verify_spec_cached(registry, raw_spec, &mut verified, &mut verified_len)
}

fn store_policy(target_hps: &[u8; 20], policy_id: &[u8; 32], raw_spec: &[u8], spec: &PolicySpec) {
    let pk = policy_key(target_hps, policy_id);
    storage::set(pk.as_slice(), raw_spec);
    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&(spec.stage_count as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&spec.overall_expiry_blocks.to_be_bytes());
    events::emit(&[POLICY_SET, addr_topic(target_hps), *policy_id], &ev);
}

fn compute_activate_charter_hash() -> [u8; 32] {
    ActionHasher::<96>::new(&context::self_address(), &ACTION_ACTIVATE_CHARTER).finish()
}

fn compute_set_function_auth_hash(
    target_hps: &[u8; 20],
    fn_selector: &[u8; 4],
    policy_id: &[u8; 32],
) -> [u8; 32] {
    ActionHasher::<192>::new(&context::self_address(), &ACTION_SET_FUNCTION_AUTH)
        .push_address(target_hps)
        .push_raw(fn_selector)
        .push_bytes32(policy_id)
        .finish()
}

fn compute_authorize_module_hash(
    module_hps: &[u8; 20],
    capability: &[u8; 32],
    active: bool,
) -> [u8; 32] {
    ActionHasher::<192>::new(&context::self_address(), &ACTION_AUTHORIZE_MODULE)
        .push_address(module_hps)
        .push_bytes32(capability)
        .push_u64(u64::from(active))
        .finish()
}

fn compute_define_role_hash(role_id: &[u8; 32]) -> [u8; 32] {
    ActionHasher::<128>::new(&context::self_address(), &ACTION_DEFINE_ROLE)
        .push_bytes32(role_id)
        .finish()
}

fn compute_set_policy_hash(
    target_hps: &[u8; 20],
    policy_id: &[u8; 32],
    raw_spec: &[u8],
) -> [u8; 32] {
    ActionHasher::<192>::new(&context::self_address(), &TAG_SET_POLICY)
        .push_address(target_hps)
        .push_bytes32(policy_id)
        .push_bytes_digest(raw_spec)
        .finish()
}

fn compute_deactivate_hash(target_hps: &[u8; 20], policy_id: &[u8; 32]) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &TAG_DEACTIVATE_POLICY)
        .push_address(target_hps)
        .push_bytes32(policy_id)
        .finish()
}

fn compute_add_director_hash(director: &[u8; 20]) -> [u8; 32] {
    ActionHasher::<128>::new(&context::self_address(), &ACTION_ADD_DIRECTOR)
        .push_address(director)
        .finish()
}

fn compute_remove_director_hash(director: &[u8; 20]) -> [u8; 32] {
    ActionHasher::<128>::new(&context::self_address(), &ACTION_REMOVE_DIRECTOR)
        .push_address(director)
        .finish()
}

fn compute_register_share_class_hash(
    share_ledger: &[u8; 20],
    votes_per_share: u64,
    conversion_numer: u64,
    conversion_denom: u64,
) -> [u8; 32] {
    ActionHasher::<192>::new(&context::self_address(), &ACTION_REGISTER_SHARE_CLASS)
        .push_address(share_ledger)
        .push_u64(votes_per_share)
        .push_u64(conversion_numer)
        .push_u64(conversion_denom)
        .finish()
}

fn compute_grant_role_hash(role_id: &[u8; 32], account: &[u8; 20]) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &ACTION_GRANT_ROLE)
        .push_bytes32(role_id)
        .push_address(account)
        .finish()
}

fn compute_revoke_role_hash(role_id: &[u8; 32], account: &[u8; 20]) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &ACTION_REVOKE_ROLE)
        .push_bytes32(role_id)
        .push_address(account)
        .finish()
}

/// Compute `(shareholder_converted_common_shares, company_total_converted_common_shares)` summed
/// across all registered share classes in this `CorporateCharter`.
fn compute_converted_common_totals(shareholder: &[u8; 20]) -> (u64, u64) {
    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    let count = load_share_classes(&mut classes);
    let mut holder_common = 0u64;
    let mut total_common = 0u64;
    let mut i = 0;
    while i < count {
        let c = &classes[i];
        if *shareholder != [0u8; 20] {
            let bal_cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") })
                .push_address(shareholder);
            let bal = call::static_call_u64(&c.ledger, bal_cd.as_slice()).unwrap_or(0);
            holder_common = holder_common.saturating_add(c.converted_common_shares(bal));
        }
        let sup_cd = CallEncoder::<16>::new(const { selector("totalOutstanding()") });
        let supply = call::static_call_u64(&c.ledger, sup_cd.as_slice()).unwrap_or(0);
        total_common = total_common.saturating_add(c.converted_common_shares(supply));
        i += 1;
    }
    (holder_common, total_common)
}

fn load_role_members(role_id: &[u8; 32], out: &mut [[u8; 20]; MAX_MEMBERS_PER_STAGE]) -> usize {
    let rk = role_members_key(role_id);
    let mut raw = [0u8; MAX_MEMBERS_PER_STAGE * 20];
    let Some(n) = storage::get_into(rk.as_slice(), &mut raw) else {
        return 0;
    };
    let count = (n / 20).min(MAX_MEMBERS_PER_STAGE);
    let mut i = 0;
    while i < count {
        out[i].copy_from_slice(&raw[i * 20..(i + 1) * 20]);
        i += 1;
    }
    count
}

/// Define a role in the CorporateCharter (`rdef:<role_id> = 1`) and ensure a role-backed 1-of-N
/// `PolicySpec` (`StageSpec::for_role(*role_id, 1, exp)`) is registered under `([0u8; 20], role_id)`
/// even when `0` identities currently hold `role_id`.
fn define_role_internal(role_id: &[u8; 32], expiry_blocks: u64) -> Result<bool, i32> {
    if *role_id == [0u8; 32] {
        return Err(-59);
    }
    let exp = if expiry_blocks == 0 { 50 } else { expiry_blocks };
    let newly_defined = if !is_role_defined(role_id) {
        let cnt = storage::get_u64(KEY_DEFINED_ROLES_COUNT);
        if (cnt as usize) >= MAX_DEFINED_ROLES {
            return Err(-61);
        }
        storage::set_u64(role_defined_key(role_id).as_slice(), 1);
        storage::set(defined_role_at_key(cnt).as_slice(), role_id);
        storage::set_u64(KEY_DEFINED_ROLES_COUNT, cnt + 1);
        true
    } else {
        false
    };

    let stage = StageSpec::for_role(*role_id, 1, exp).ok_or(ERR_POLICY_INVALID)?;
    let spec = PolicySpec::new(exp.saturating_mul(2))
        .add_stage(stage)
        .ok_or(ERR_POLICY_INVALID)?;
    let mut enc = [0u8; MAX_ENCODED_POLICY_BYTES];
    let enc_len = spec.encode(&mut enc).ok_or(ERR_POLICY_INVALID)?;

    let pk = policy_key(&[0u8; 20], role_id);
    if !storage::exists(pk.as_slice()) {
        store_policy(&[0u8; 20], role_id, &enc[..enc_len], &spec);
    }
    if *role_id == ROLE_PRODUCT_MANAGER
        && !storage::exists(policy_key(&[0u8; 20], &POLICY_PRODUCT_MANAGEMENT).as_slice())
    {
        store_policy(
            &[0u8; 20],
            &POLICY_PRODUCT_MANAGEMENT,
            &enc[..enc_len],
            &spec,
        );
    }
    if *role_id == ROLE_BANK_ORACLE
        && !storage::exists(policy_key(&[0u8; 20], &POLICY_BANK_ORACLE).as_slice())
    {
        store_policy(&[0u8; 20], &POLICY_BANK_ORACLE, &enc[..enc_len], &spec);
    }
    Ok(newly_defined)
}

fn save_role_members(
    role_id: &[u8; 32],
    members: &[[u8; 20]; MAX_MEMBERS_PER_STAGE],
    count: usize,
) -> Result<(), i32> {
    let rk = role_members_key(role_id);
    if count == 0 {
        storage::set(rk.as_slice(), &[]);
    } else {
        let mut raw = [0u8; MAX_MEMBERS_PER_STAGE * 20];
        let mut i = 0;
        while i < count {
            raw[i * 20..(i + 1) * 20].copy_from_slice(&members[i]);
            i += 1;
        }
        storage::set(rk.as_slice(), &raw[..count * 20]);
    }

    let exp = {
        let bexp = storage::get_u64(KEY_BOARD_EXPIRY);
        if bexp == 0 { 50 } else { bexp }
    };
    let _ = define_role_internal(role_id, exp)?;
    Ok(())
}

fn grant_role_internal(role_id: &[u8; 32], account: &[u8; 20]) -> Result<usize, i32> {
    if !is_role_defined(role_id) {
        return Err(ERR_ROLE_NOT_DEFINED);
    }
    let mut members = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_role_members(role_id, &mut members);
    let mut i = 0;
    while i < count {
        if &members[i] == account {
            storage::set_u64(role_has_key(role_id, account).as_slice(), 1);
            return Ok(count);
        }
        i += 1;
    }
    if count >= MAX_MEMBERS_PER_STAGE {
        return Err(-61);
    }
    members[count] = *account;
    let new_count = count + 1;
    storage::set_u64(role_has_key(role_id, account).as_slice(), 1);
    save_role_members(role_id, &members, new_count)?;
    Ok(new_count)
}

fn has_active_role(registry: &[u8; 20], role_id: &[u8; 32], account: &[u8; 20]) -> bool {
    if *account == [0u8; 20] {
        return false;
    }
    if storage::get_u64(role_has_key(role_id, account).as_slice()) != 1 {
        return false;
    }
    require_valid_identity(registry, account).is_ok()
}

fn load_share_classes(out: &mut [ShareClassSpec; MAX_SHARE_CLASSES]) -> usize {
    let mut raw = [0u8; MAX_SHARE_CLASSES * ShareClassSpec::ENCODED_LEN];
    let Some(n) = storage::get_into(KEY_SHARE_CLASSES_BLOB, &mut raw) else {
        return 0;
    };
    let count = (n / ShareClassSpec::ENCODED_LEN).min(MAX_SHARE_CLASSES);
    let mut i = 0;
    while i < count {
        let base = i * ShareClassSpec::ENCODED_LEN;
        let Some(spec) = ShareClassSpec::decode(&raw[base..base + ShareClassSpec::ENCODED_LEN])
        else {
            return i;
        };
        out[i] = spec;
        i += 1;
    }
    count
}

fn save_share_classes(classes: &[ShareClassSpec; MAX_SHARE_CLASSES], count: usize) {
    let mut raw = [0u8; MAX_SHARE_CLASSES * ShareClassSpec::ENCODED_LEN];
    let mut i = 0;
    while i < count {
        let base = i * ShareClassSpec::ENCODED_LEN;
        let enc = classes[i].encode();
        raw[base..base + ShareClassSpec::ENCODED_LEN].copy_from_slice(&enc);
        i += 1;
    }
    storage::set(
        KEY_SHARE_CLASSES_BLOB,
        &raw[..count * ShareClassSpec::ENCODED_LEN],
    );
}

fn load_directors(out: &mut [[u8; 20]; MAX_MEMBERS_PER_STAGE]) -> usize {
    let mut raw = [0u8; MAX_MEMBERS_PER_STAGE * 20];
    let Some(n) = storage::get_into(KEY_DIRECTORS_BLOB, &mut raw) else {
        return 0;
    };
    let count = (n / 20).min(MAX_MEMBERS_PER_STAGE);
    let mut i = 0;
    while i < count {
        out[i].copy_from_slice(&raw[i * 20..(i + 1) * 20]);
        i += 1;
    }
    count
}

fn director_consent_key(account: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"chr:dcon:").push(account)
}

fn director_pending_key(account: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"chr:dpend:").push(account)
}

fn director_pending_auth_key(account: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"chr:dpaut:").push(account)
}

fn has_director_consented(account: &[u8; 20]) -> bool {
    *account != [0u8; 20] && storage::get_u64(director_consent_key(account).as_slice()) == 1
}

fn set_director_consented(account: &[u8; 20], consented: bool) {
    storage::set_u64(
        director_consent_key(account).as_slice(),
        u64::from(consented),
    );
}

fn load_pending_directors(out: &mut [[u8; 20]; MAX_MEMBERS_PER_STAGE]) -> usize {
    let mut raw = [0u8; MAX_MEMBERS_PER_STAGE * 20];
    let Some(n) = storage::get_into(KEY_PENDING_DIRECTORS_BLOB, &mut raw) else {
        return 0;
    };
    let count = (n / 20).min(MAX_MEMBERS_PER_STAGE);
    let mut i = 0;
    while i < count {
        out[i].copy_from_slice(&raw[i * 20..(i + 1) * 20]);
        i += 1;
    }
    count
}

fn save_pending_directors(pending: &[[u8; 20]; MAX_MEMBERS_PER_STAGE], count: usize) {
    if count == 0 {
        storage::set(KEY_PENDING_DIRECTORS_BLOB, &[]);
    } else {
        let mut raw = [0u8; MAX_MEMBERS_PER_STAGE * 20];
        let mut i = 0;
        while i < count {
            raw[i * 20..(i + 1) * 20].copy_from_slice(&pending[i]);
            i += 1;
        }
        storage::set(KEY_PENDING_DIRECTORS_BLOB, &raw[..count * 20]);
    }
}

fn remove_pending_director(account: &[u8; 20]) -> bool {
    storage::set_u64(director_pending_key(account).as_slice(), 0);
    let mut pending = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_pending_directors(&mut pending);
    let mut found: Option<usize> = None;
    let mut i = 0;
    while i < count {
        if &pending[i] == account {
            found = Some(i);
            break;
        }
        i += 1;
    }
    if let Some(idx) = found {
        let mut j = idx;
        while j + 1 < count {
            pending[j] = pending[j + 1];
            j += 1;
        }
        pending[count - 1] = [0u8; 20];
        save_pending_directors(&pending, count - 1);
        true
    } else {
        false
    }
}

fn seed_initial_director_consents(caller: &[u8; 20]) {
    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_directors(&mut dirs);
    let now = context::block_number();
    let mut i = 0;
    while i < count {
        if &dirs[i] == caller {
            set_director_consented(caller, true);
            events::emit(&[DIRECTOR_CONSENTED, addr_topic(caller)], &now.to_be_bytes());
        } else {
            events::emit(
                &[
                    DIRECTOR_PENDING_CONSENT,
                    addr_topic(&dirs[i]),
                    addr_topic(&[0u8; 20]),
                ],
                &now.to_be_bytes(),
            );
        }
        i += 1;
    }
}

fn count_unconsented_directors() -> usize {
    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_directors(&mut dirs);
    let mut missing = 0usize;
    let mut i = 0;
    while i < count {
        if !has_director_consented(&dirs[i]) {
            missing += 1;
        }
        i += 1;
    }
    missing
}

fn sync_director_role_members(
    directors: &[[u8; 20]; MAX_MEMBERS_PER_STAGE],
    count: usize,
) -> Result<(), i32> {
    let mut prev_members = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let prev_cnt = load_role_members(&ROLE_DIRECTOR, &mut prev_members);
    let mut p = 0;
    while p < prev_cnt {
        storage::set_u64(role_has_key(&ROLE_DIRECTOR, &prev_members[p]).as_slice(), 0);
        p += 1;
    }
    let mut i = 0;
    while i < count {
        storage::set_u64(role_has_key(&ROLE_DIRECTOR, &directors[i]).as_slice(), 1);
        i += 1;
    }
    save_role_members(&ROLE_DIRECTOR, directors, count)
}

fn save_directors_and_sync_board_policy(
    directors: &[[u8; 20]; MAX_MEMBERS_PER_STAGE],
    count: usize,
    expiry_blocks: u64,
) -> Result<(), i32> {
    let mut raw = [0u8; MAX_MEMBERS_PER_STAGE * 20];
    let mut i = 0;
    while i < count {
        raw[i * 20..(i + 1) * 20].copy_from_slice(&directors[i]);
        i += 1;
    }
    storage::set(KEY_DIRECTORS_BLOB, &raw[..count * 20]);
    storage::set_u64(KEY_BOARD_EXPIRY, expiry_blocks);
    sync_director_role_members(directors, count)?;

    if count > 0 {
        let mut existing_buf = [0u8; MAX_ENCODED_POLICY_BYTES];
        let keep_role_backed = if let Some(n) = storage::get_into(
            policy_key(&[0u8; 20], &POLICY_BOARD_RESOLUTION).as_slice(),
            &mut existing_buf,
        ) {
            if let Some(existing_spec) = PolicySpec::decode(&existing_buf[..n]) {
                existing_spec.stage_count > 0 && existing_spec.stages[0].role_count > 0
            } else {
                false
            }
        } else {
            false
        };

        if !keep_role_backed {
            let exp = if expiry_blocks == 0 { 50 } else { expiry_blocks };
            let mut stage = StageSpec::new(count as u64, exp);
            let mut j = 0;
            while j < count {
                stage = stage
                    .add_member(directors[j], 1)
                    .ok_or(ERR_POLICY_INVALID)?;
                j += 1;
            }
            let spec = PolicySpec::new(exp * 2)
                .add_stage(stage)
                .ok_or(ERR_POLICY_INVALID)?;
            let mut enc = [0u8; MAX_ENCODED_POLICY_BYTES];
            let enc_len = spec.encode(&mut enc).ok_or(ERR_POLICY_INVALID)?;
            store_policy(&[0u8; 20], &POLICY_BOARD_RESOLUTION, &enc[..enc_len], &spec);
        }
    }
    Ok(())
}

/// Seed default `([0u8; 20], fn_selector) -> policy_id` mappings for Charter governance functions
/// not explicitly overridden at construction.
fn seed_default_function_auths(me: &[u8; 20]) {
    let super_pol = if policy_exists_for(me, &POLICY_SUPER_GOVERNANCE) {
        POLICY_SUPER_GOVERNANCE
    } else if policy_exists_for(me, &POLICY_SHAREHOLDER_SUPERMAJORITY) {
        POLICY_SHAREHOLDER_SUPERMAJORITY
    } else {
        [0u8; 32]
    };

    let activate_pol = if policy_exists_for(me, &POLICY_FIRST_SHAREHOLDER_RESOLUTION) {
        POLICY_FIRST_SHAREHOLDER_RESOLUTION
    } else if policy_exists_for(me, &POLICY_SHAREHOLDER_SUPERMAJORITY) {
        POLICY_SHAREHOLDER_SUPERMAJORITY
    } else {
        super_pol
    };

    let board_pol = if policy_exists_for(me, &POLICY_BOARD_RESOLUTION) {
        POLICY_BOARD_RESOLUTION
    } else {
        super_pol
    };

    let defaults: [([u8; 4], [u8; 32]); 14] = [
        (SEL_ACTIVATE_CHARTER, activate_pol),
        (SEL_SET_FUNCTION_AUTH, super_pol),
        (SEL_AUTHORIZE_MODULE, board_pol),
        (SEL_DEFINE_ROLE, super_pol),
        (SEL_SET_POLICY, super_pol),
        (SEL_DEACTIVATE_POLICY, super_pol),
        (SEL_ADD_DIRECTOR, super_pol),
        (SEL_REMOVE_DIRECTOR, super_pol),
        (SEL_REGISTER_SHARE_CLASS, super_pol),
        (SEL_SET_TREASURY, super_pol),
        (SEL_SET_ACCOUNTING_LEDGER, super_pol),
        (SEL_GRANT_ROLE, board_pol),
        (SEL_REVOKE_ROLE, board_pol),
        (
            const { selector("authorizeFuturesUnderwriting(address,uint64,address)") },
            super_pol,
        ),
    ];

    let mut i = 0;
    while i < defaults.len() {
        let (sel, pol) = defaults[i];
        if pol != [0u8; 32] && get_function_auth(&[0u8; 20], &sel).is_none() {
            store_function_auth(&[0u8; 20], &sel, &pol, false);
        }
        i += 1;
    }
}

fn ensure_initialized_any_state_caller() -> Result<([u8; 20], [u8; 20]), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-57);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-57)?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;
    Ok((registry, caller))
}

fn ensure_initialized_and_valid_caller() -> Result<([u8; 20], [u8; 20]), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-57);
    }
    if storage::get_u64(KEY_STATE) != CHARTER_STATE_ACTIVE {
        return Err(ERR_CHARTER_NOT_ACTIVE);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-57)?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;
    Ok((registry, caller))
}

fn parse_and_store_policies_blob(
    registry: &[u8; 20],
    blob: &[u8],
    verified: &mut [[u8; 20]; MAX_MEMBERS_PER_STAGE],
    verified_len: &mut usize,
) -> Result<(usize, bool), i32> {
    let count = u16::from_be_bytes([blob[0], blob[1]]) as usize;
    if count == 0 || count > 64 {
        return Err(-59);
    }

    let me = context::self_address();
    let mut pos = 2usize;
    let mut has_super = false;
    let mut i = 0;

    while i < count {
        if pos + 54 > blob.len() {
            return Err(-60);
        }
        let mut target = [0u8; 20];
        target.copy_from_slice(&blob[pos..pos + 20]);
        let mut policy_id = [0u8; 32];
        policy_id.copy_from_slice(&blob[pos + 20..pos + 52]);
        let spec_len = u16::from_be_bytes([blob[pos + 52], blob[pos + 53]]) as usize;
        pos += 54;

        if policy_id == [0u8; 32] || pos + spec_len > blob.len() {
            return Err(-60);
        }
        let raw_spec = &blob[pos..pos + spec_len];
        pos += spec_len;

        let spec = validate_and_verify_spec_cached(registry, raw_spec, verified, verified_len)?;
        if (policy_id == POLICY_SUPER_GOVERNANCE || policy_id == POLICY_SHAREHOLDER_SUPERMAJORITY)
            && (target == [0u8; 20] || target == me)
        {
            has_super = true;
        }
        store_policy(&target, &policy_id, raw_spec, &spec);

        if policy_id == POLICY_BOARD_RESOLUTION
            && (target == [0u8; 20] || target == me)
            && spec.stage_count >= 1
            && spec.stages[0].member_count > 0
        {
            let st0 = &spec.stages[0];
            let mut init_dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
            let mut d = 0;
            while d < st0.member_count {
                init_dirs[d] = st0.members[d].identity;
                d += 1;
            }
            let mut raw_dirs = [0u8; MAX_MEMBERS_PER_STAGE * 20];
            let mut r = 0;
            while r < st0.member_count {
                raw_dirs[r * 20..(r + 1) * 20].copy_from_slice(&init_dirs[r]);
                r += 1;
            }
            storage::set(KEY_DIRECTORS_BLOB, &raw_dirs[..st0.member_count * 20]);
            storage::set_u64(KEY_BOARD_EXPIRY, st0.expiry_blocks);
            sync_director_role_members(&init_dirs, st0.member_count)?;
        }
        i += 1;
    }

    if pos != blob.len() {
        return Err(-60);
    }
    Ok((count, has_super))
}

/// Genesis initializer (2-argument form with canonical pre-defined roles and default per-function
/// authorization mappings).
/// Starts in `CHARTER_STATE_PENDING_RATIFICATION (1)` — a First Shareholder Resolution
/// (`activateCharter(address)`) MUST be passed to activate this CorporateCharter!
fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-58);
    }
    let registry = args.address(0).ok_or(-3)?;
    let blob = args.dynamic_bytes(1).ok_or(-3)?;
    if registry == [0u8; 20] || blob.len() < 2 {
        return Err(-59);
    }

    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    for canonical_role in [
        ROLE_SHAREHOLDER,
        ROLE_DIRECTOR,
        ROLE_PRODUCT_MANAGER,
        ROLE_TREASURY_MANAGER,
        ROLE_BANK_ORACLE,
    ] {
        define_role_internal(&canonical_role, 50)?;
    }

    let mut verified = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    verified[0] = caller;
    let mut verified_len = 1usize;
    let (count, has_super) =
        parse_and_store_policies_blob(&registry, blob, &mut verified, &mut verified_len)?;
    if !has_super {
        return Err(-60);
    }

    let me = context::self_address();
    seed_default_function_auths(&me);

    storage::set_address(KEY_REGISTRY, &registry);
    storage::set_address(KEY_INITIALIZER, &caller);
    storage::set_address(KEY_TREASURY, &caller);
    storage::set_u64(KEY_INIT, 1);
    storage::set_u64(KEY_STATE, CHARTER_STATE_PENDING_RATIFICATION);
    seed_initial_director_consents(&caller);
    auto_provision_company_social_group();

    events::emit(
        &[CHARTER_INITIALIZED, addr_topic(&registry)],
        &(count as u64).to_be_bytes(),
    );
    Ok(())
}

fn handle_initialize_with_governance_5(args: &CalldataReader) -> Result<(), i32> {
    let registry = args.address(0).ok_or(-3)?;
    let roles_blob = args.dynamic_bytes(1).ok_or(-3)?;
    let policies_blob = args.dynamic_bytes(2).ok_or(-3)?;
    let fn_auths_blob = args.dynamic_bytes(3).ok_or(-3)?;
    let share_classes_blob = args.dynamic_bytes(4).ok_or(-3)?;
    execute_initialize_with_governance(
        &registry,
        roles_blob,
        policies_blob,
        fn_auths_blob,
        share_classes_blob,
        &[],
    )
}

fn handle_initialize_with_governance_6(args: &CalldataReader) -> Result<(), i32> {
    let registry = args.address(0).ok_or(-3)?;
    let roles_blob = args.dynamic_bytes(1).ok_or(-3)?;
    let policies_blob = args.dynamic_bytes(2).ok_or(-3)?;
    let fn_auths_blob = args.dynamic_bytes(3).ok_or(-3)?;
    let share_classes_blob = args.dynamic_bytes(4).ok_or(-3)?;
    let modules_blob = args.dynamic_bytes(5).ok_or(-3)?;
    execute_initialize_with_governance(
        &registry,
        roles_blob,
        policies_blob,
        fn_auths_blob,
        share_classes_blob,
        modules_blob,
    )
}

/// Full institutional constructor defining at construction:
/// 1. `registry`: `IdentityRegistry` HPS address.
/// 2. `roles_blob`: `[role_count: u16 BE]` + per role `[role_id: 32B][member_count: u16 BE][members: member_count * 20B]`
///    (`member_count` MAY be `0` so all roles required by authorization processes are defined up front).
/// 3. `policies_blob`: `[policy_count: u16 BE]` + per policy `[target_hps: 20B][policy_id: 32B][spec_len: u16 BE][spec]`.
/// 4. `fn_auths_blob`: `[fn_count: u16 BE]` + `fn_count * 56B` (`FunctionAuthRule`: `[target_hps: 20B][fn_selector: 4B][policy_id: 32B]`).
/// 5. `share_classes_blob`: empty `&[]` OR `[class_count: u16 BE]` + `class_count * 44B` (`ShareClassSpec`).
/// 6. `modules_blob`: empty `&[]` OR `[mod_count: u16 BE]` + `mod_count * 52B` (`AuthorizedModuleSpec`).
///
/// Leaves `CorporateCharter` in `CHARTER_STATE_PENDING_RATIFICATION (1)` until `activateCharter(address)` passes!
fn execute_initialize_with_governance(
    registry: &[u8; 20],
    roles_blob: &[u8],
    policies_blob: &[u8],
    fn_auths_blob: &[u8],
    share_classes_blob: &[u8],
    modules_blob: &[u8],
) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-58);
    }
    if *registry == [0u8; 20] || roles_blob.len() < 2 || policies_blob.len() < 2 {
        return Err(-59);
    }

    let caller = context::msg_sender();
    require_valid_identity(registry, &caller)?;

    let mut verified = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    verified[0] = caller;
    let mut verified_len = 1usize;

    // 1. Parse & register all defined roles (even roles with `member_count == 0`!)
    let role_count = u16::from_be_bytes([roles_blob[0], roles_blob[1]]) as usize;
    if role_count == 0 || role_count > MAX_DEFINED_ROLES {
        return Err(-59);
    }
    let mut rpos = 2usize;
    let mut r = 0usize;
    while r < role_count {
        if rpos + 34 > roles_blob.len() {
            return Err(-59);
        }
        let mut role_id = [0u8; 32];
        role_id.copy_from_slice(&roles_blob[rpos..rpos + 32]);
        let m_cnt = u16::from_be_bytes([roles_blob[rpos + 32], roles_blob[rpos + 33]]) as usize;
        rpos += 34;

        if role_id == [0u8; 32]
            || is_role_defined(&role_id)
            || m_cnt > MAX_MEMBERS_PER_STAGE
            || rpos + m_cnt * 20 > roles_blob.len()
        {
            return Err(-59);
        }

        define_role_internal(&role_id, 50)?;

        let mut members = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
        let mut m = 0usize;
        while m < m_cnt {
            let mut acct = [0u8; 20];
            acct.copy_from_slice(&roles_blob[rpos..rpos + 20]);
            rpos += 20;
            if acct == [0u8; 20] {
                return Err(-59);
            }
            let mut dup = false;
            let mut prev = 0;
            while prev < m {
                if members[prev] == acct {
                    dup = true;
                    break;
                }
                prev += 1;
            }
            if dup {
                return Err(-59);
            }

            let mut seen = false;
            let mut k = 0;
            while k < verified_len {
                if verified[k] == acct {
                    seen = true;
                    break;
                }
                k += 1;
            }
            if !seen {
                require_provisioned_or_valid_identity(registry, &acct)?;
                if verified_len < MAX_MEMBERS_PER_STAGE {
                    verified[verified_len] = acct;
                    verified_len += 1;
                }
            }

            members[m] = acct;
            storage::set_u64(role_has_key(&role_id, &acct).as_slice(), 1);
            m += 1;
        }
        save_role_members(&role_id, &members, m_cnt)?;

        if role_id == ROLE_DIRECTOR && m_cnt > 0 {
            let mut raw_dirs = [0u8; MAX_MEMBERS_PER_STAGE * 20];
            let mut d = 0;
            while d < m_cnt {
                raw_dirs[d * 20..(d + 1) * 20].copy_from_slice(&members[d]);
                d += 1;
            }
            storage::set(KEY_DIRECTORS_BLOB, &raw_dirs[..m_cnt * 20]);
            storage::set_u64(KEY_BOARD_EXPIRY, 50);
        }
        r += 1;
    }
    if rpos != roles_blob.len() {
        return Err(-60);
    }

    // 2. Parse & store all policies (verifying every StageRole is defined in this CorporateCharter!)
    let (pol_count, _has_super) =
        parse_and_store_policies_blob(registry, policies_blob, &mut verified, &mut verified_len)?;

    let me = context::self_address();

    // 3. Parse & store explicit scoped per-function authorization rules `(targetHps, fnSelector) -> policyId`
    if !fn_auths_blob.is_empty() {
        if fn_auths_blob.len() < 2 {
            return Err(-59);
        }
        let fn_count = u16::from_be_bytes([fn_auths_blob[0], fn_auths_blob[1]]) as usize;
        if 2 + fn_count * FunctionAuthRule::ENCODED_LEN != fn_auths_blob.len() {
            return Err(-60);
        }
        let mut fpos = 2usize;
        let mut f = 0usize;
        while f < fn_count {
            let rule = FunctionAuthRule::decode(
                &fn_auths_blob[fpos..fpos + FunctionAuthRule::ENCODED_LEN],
            )
            .ok_or(ERR_POLICY_INVALID)?;
            let check_target = if rule.target_hps == [0u8; 20] {
                me
            } else {
                rule.target_hps
            };
            if !policy_exists_for(&check_target, &rule.policy_id) {
                return Err(ERR_POLICY_INVALID);
            }
            store_function_auth(&rule.target_hps, &rule.fn_selector, &rule.policy_id, true);
            fpos += FunctionAuthRule::ENCODED_LEN;
            f += 1;
        }
    }

    seed_default_function_auths(&me);

    let act_pol = require_charter_function_auth(&SEL_ACTIVATE_CHARTER)?;
    let gov_pol = require_charter_function_auth(&SEL_SET_FUNCTION_AUTH)?;
    if !policy_exists_for(&me, &act_pol) || !policy_exists_for(&me, &gov_pol) {
        return Err(ERR_POLICY_INVALID);
    }

    // 4. Optional initial authorized share classes (Option 4A)
    if !share_classes_blob.is_empty() {
        if share_classes_blob.len() < 2 {
            return Err(-59);
        }
        let sc_count = u16::from_be_bytes([share_classes_blob[0], share_classes_blob[1]]) as usize;
        if sc_count > MAX_SHARE_CLASSES
            || 2 + sc_count * ShareClassSpec::ENCODED_LEN != share_classes_blob.len()
        {
            return Err(-60);
        }
        let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
        let mut spos = 2usize;
        let mut s = 0usize;
        while s < sc_count {
            let spec = ShareClassSpec::decode(
                &share_classes_blob[spos..spos + ShareClassSpec::ENCODED_LEN],
            )
            .ok_or(-59)?;
            if spec.ledger == [0u8; 20] || spec.conversion_numer == 0 || spec.conversion_denom == 0
            {
                return Err(-59);
            }
            classes[s] = spec;
            spos += ShareClassSpec::ENCODED_LEN;
            s += 1;
        }
        save_share_classes(&classes, sc_count);
    }

    // 5. Optional initial authorized sibling company modules (`ShareCapital`, `ProductLedger`, etc.)
    if !modules_blob.is_empty() {
        if modules_blob.len() < 2 {
            return Err(-59);
        }
        let mod_count = u16::from_be_bytes([modules_blob[0], modules_blob[1]]) as usize;
        if mod_count > MAX_AUTHORIZED_MODULES
            || 2 + mod_count * AuthorizedModuleSpec::ENCODED_LEN != modules_blob.len()
        {
            return Err(-60);
        }
        let mut mpos = 2usize;
        let mut m = 0usize;
        while m < mod_count {
            let spec = AuthorizedModuleSpec::decode(
                &modules_blob[mpos..mpos + AuthorizedModuleSpec::ENCODED_LEN],
            )
            .ok_or(-59)?;
            storage::set_u64(
                module_auth_key(&spec.module_hps, &spec.capability).as_slice(),
                1,
            );
            storage::set_u64(
                module_configured_key(&spec.module_hps, &spec.capability).as_slice(),
                1,
            );
            if spec.capability == CAP_EQUITY_SETTLEMENT {
                storage::set_address(KEY_EQ_SETTLEMENT_MOD, &spec.module_hps);
            }
            mpos += AuthorizedModuleSpec::ENCODED_LEN;
            m += 1;
        }
    }

    storage::set_address(KEY_REGISTRY, registry);
    storage::set_address(KEY_INITIALIZER, &caller);
    storage::set_address(KEY_TREASURY, &caller);
    storage::set_u64(KEY_INIT, 1);
    storage::set_u64(KEY_STATE, CHARTER_STATE_PENDING_RATIFICATION);
    seed_initial_director_consents(&caller);
    auto_provision_company_social_group();

    events::emit(
        &[CHARTER_INITIALIZED, addr_topic(registry)],
        &(pol_count as u64).to_be_bytes(),
    );
    Ok(())
}

/// Pass the **First Shareholder Resolution** to ratify and activate a newly created `CorporateCharter`,
/// transitioning its state from `CHARTER_STATE_PENDING_RATIFICATION (1)` to `CHARTER_STATE_ACTIVE (2)`.
///
/// Constitutional Rule: In addition to the required Shareholder Super-Majority (`shareholder_auth`),
/// **every named Initial Director** must have signed `consentToDirectorship()` (the incorporating
/// `caller` is auto-consented at construction; any additional Initial Directors must consent on-chain).
/// Minority non-director shareholders do not block activation once `>= 75%` shareholders ratify.
fn handle_activate_charter(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_any_state_caller()?;
    let st = storage::get_u64(KEY_STATE);
    if st == CHARTER_STATE_ACTIVE {
        return Err(ERR_CHARTER_ALREADY_ACTIVE);
    }
    if st != CHARTER_STATE_PENDING_RATIFICATION {
        return Err(ERR_CHARTER_NOT_ACTIVE);
    }

    // If caller happens to be an initial director invoking activateCharter directly, count their signature as consent too
    let mut init_dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let init_dir_cnt = load_directors(&mut init_dirs);
    let mut d = 0;
    while d < init_dir_cnt {
        if init_dirs[d] == caller && !has_director_consented(&caller) {
            set_director_consented(&caller, true);
            events::emit(
                &[DIRECTOR_CONSENTED, addr_topic(&caller)],
                &context::block_number().to_be_bytes(),
            );
        }
        d += 1;
    }

    if count_unconsented_directors() > 0 {
        return Err(ERR_DIRECTOR_CONSENT_REQUIRED);
    }

    let shareholder_auth = args.address(0).ok_or(-3)?;
    let req_pol = require_charter_function_auth(&SEL_ACTIVATE_CHARTER)?;
    let action_hash = compute_activate_charter_hash();
    let me = context::self_address();

    verify_and_consume_auth(
        &registry,
        &shareholder_auth,
        &me,
        &req_pol,
        &action_hash,
        &caller,
    )?;

    let now = context::block_number();
    storage::set_u64(KEY_STATE, CHARTER_STATE_ACTIVE);
    storage::set_u64(KEY_ACTIVATED_BLOCK, now);
    storage::set_address(KEY_ACTIVATION_AUTH, &shareholder_auth);
    if shareholder_auth == [0u8; 20] {
        let (holder_common, _) = compute_converted_common_totals(&caller);
        if holder_common > 0 {
            storage::set_u64(sha_signed_charter_key(&caller).as_slice(), 1);
            if is_role_defined(&ROLE_SHAREHOLDER)
                && storage::get_u64(role_has_key(&ROLE_SHAREHOLDER, &caller).as_slice()) == 0
            {
                let _ = grant_role_internal(&ROLE_SHAREHOLDER, &caller);
            }
        }
    }
    auto_provision_company_social_group();

    events::emit(
        &[
            CHARTER_ACTIVATED,
            addr_topic(&shareholder_auth),
            addr_topic(&caller),
        ],
        &now.to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_state(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        ret::write_u64_word(CHARTER_STATE_UNINITIALIZED);
    } else {
        ret::write_u64_word(storage::get_u64(KEY_STATE));
    }
    Ok(())
}

fn handle_is_active(_args: &CalldataReader) -> Result<(), i32> {
    let active =
        storage::get_u64(KEY_INIT) == 1 && storage::get_u64(KEY_STATE) == CHARTER_STATE_ACTIVE;
    ret::write_bool(active);
    Ok(())
}

fn handle_activated_at_block(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_ACTIVATED_BLOCK));
    Ok(())
}

fn compute_set_treasury_hash(new_treasury: &[u8; 20]) -> [u8; 32] {
    ActionHasher::<128>::new(&context::self_address(), &ACTION_SET_TREASURY)
        .push_address(new_treasury)
        .finish()
}

/// Verify that `sub_hps` is pinned to THIS `CorporateCharter` whenever `sub_hps` implements
/// `associatedCharter()` (rejecting unpinned `[0u8; 20]` or foreign-Charter subroutines while
/// remaining compatible with minimal unit-test stubs that return `Err` on unknown selectors).
fn verify_subroutine_pinned_to_self(sub_hps: &[u8; 20]) -> Result<(), i32> {
    if *sub_hps == [0u8; 20] {
        return Err(ERR_CHARTER_MISMATCH);
    }
    let cd = CallEncoder::<16>::new(const { selector("associatedCharter()") });
    if let Ok(raw) = call::static_call_raw(sub_hps, cd.as_slice()) {
        if raw.len() < 32 || &raw[12..32] != &context::self_address() {
            return Err(ERR_CHARTER_MISMATCH);
        }
    }
    Ok(())
}

fn is_constitutional_super_selector(sel: &[u8; 4]) -> bool {
    *sel == SEL_SET_FUNCTION_AUTH
        || *sel == SEL_SET_POLICY
        || *sel == SEL_DEACTIVATE_POLICY
        || *sel == SEL_ADD_DIRECTOR
        || *sel == SEL_REMOVE_DIRECTOR
        || *sel == SEL_REGISTER_SHARE_CLASS
        || *sel == SEL_SET_TREASURY
        || *sel == SEL_SET_ACCOUNTING_LEDGER
}

/// When `KEY_HFS_REGISTRY` is configured on this `CorporateCharter`, enforce that cash-clearing
/// and IFRS-recorder capabilities can ONLY be granted to canonical whitelisted WASM `code_hash`es!
fn verify_module_code_hash_if_hfs_registry_set(
    module_hps: &[u8; 20],
    capability: &[u8; 32],
) -> Result<(), i32> {
    let hfs_reg = storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]);
    if hfs_reg == [0u8; 20] {
        return Ok(());
    }
    if *capability == CAP_EQUITY_SETTLEMENT {
        let _ = require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_SHARE_CAPITAL, module_hps)?;
    } else if *capability == CAP_MERCHANT_PAYMENT {
        let _ = require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_PRODUCT_LEDGER, module_hps)?;
    } else if *capability == CAP_IFRS_RECORDER {
        let ok_prod =
            require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_PRODUCT_LEDGER, module_hps).is_ok();
        let ok_sc =
            require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_SHARE_CAPITAL, module_hps).is_ok();
        if !ok_prod && !ok_sc {
            return Err(ERR_UNAUTHORIZED_MODULE);
        }
    }
    Ok(())
}

fn spec_satisfies_shareholder_super(spec: &PolicySpec) -> bool {
    if spec.stage_count == 0 {
        return false;
    }
    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    if load_share_classes(&mut classes) == 0 {
        return true;
    }
    let st0 = &spec.stages[0];
    st0.has_role(&ROLE_SHAREHOLDER) && st0.required_weight >= 75
}

/// Update which authorization process (`newPolicyId`) is required to invoke `(targetHps, fnSelector)`.
/// Calling `setFunctionAuth` itself requires and consumes an `Authorization` object (`authObj`)
/// satisfying `getFunctionAuth(self, SEL_SET_FUNCTION_AUTH)`.
fn handle_set_function_auth(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let target_hps = args.address(0).ok_or(-3)?;
    let fn_selector = args.bytes4(1).ok_or(-3)?;
    let new_policy_id = args.bytes32(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    if fn_selector == [0u8; 4] || new_policy_id == [0u8; 32] {
        return Err(-59);
    }
    let me = context::self_address();
    let check_target = if target_hps == [0u8; 20] {
        me
    } else {
        target_hps
    };
    if !policy_exists_for(&check_target, &new_policy_id) {
        return Err(ERR_POLICY_INVALID);
    }

    // Prevent constitutional governance downgrade: core shareholder-reserved Charter selectors
    // can NEVER be remapped to an officer/board/1-of-1 policy below >=75% Shareholder Super-Majority!
    if (target_hps == [0u8; 20] || target_hps == me)
        && is_constitutional_super_selector(&fn_selector)
    {
        let mut pbuf = [0u8; MAX_ENCODED_POLICY_BYTES];
        let n = resolve_policy_into(&check_target, &new_policy_id, &mut pbuf)
            .ok_or(ERR_POLICY_INVALID)?;
        let pspec = PolicySpec::decode(&pbuf[..n]).ok_or(ERR_POLICY_INVALID)?;
        if !spec_satisfies_shareholder_super(&pspec) {
            return Err(ERR_GOVERNANCE_DOWNGRADE);
        }
    }

    let gov_policy = require_charter_function_auth(&SEL_SET_FUNCTION_AUTH)?;
    let action_hash = compute_set_function_auth_hash(&target_hps, &fn_selector, &new_policy_id);
    verify_and_consume_auth(&registry, &auth_obj, &me, &gov_policy, &action_hash, &caller)?;

    let old_policy = get_function_auth(&target_hps, &fn_selector).unwrap_or([0u8; 32]);
    store_function_auth(&target_hps, &fn_selector, &new_policy_id, true);

    let mut sel_data = [0u8; 52];
    sel_data[0..4].copy_from_slice(&fn_selector);
    sel_data[4..36].copy_from_slice(&old_policy);
    sel_data[36..52].copy_from_slice(&auth_obj[0..16]);
    events::emit(
        &[FUNCTION_AUTH_UPDATED, addr_topic(&target_hps), new_policy_id],
        &sel_data,
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_get_function_auth(args: &CalldataReader) -> Result<(), i32> {
    let target_hps = args.address(0).ok_or(-3)?;
    let fn_selector = args.bytes4(1).ok_or(-3)?;
    let pol = get_function_auth(&target_hps, &fn_selector).unwrap_or([0u8; 32]);
    ret::write_word(&pol);
    Ok(())
}

/// Grant or revoke a governed capability (`capability`, e.g., `CAP_EQUITY_SETTLEMENT` or
/// `CAP_MERCHANT_PAYMENT`) for a sibling company HPS (`moduleHps`).
fn handle_authorize_module(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let module_hps = args.address(0).ok_or(-3)?;
    let capability = args.bytes32(1).ok_or(-3)?;
    let active = args.bool(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    if module_hps == [0u8; 20] || capability == [0u8; 32] {
        return Err(-59);
    }
    if active {
        verify_subroutine_pinned_to_self(&module_hps)?;
        verify_module_code_hash_if_hfs_registry_set(&module_hps, &capability)?;
    }

    let cfg_key = module_configured_key(&module_hps, &capability);
    let existing_eq_mod = storage::get_address(KEY_EQ_SETTLEMENT_MOD).unwrap_or([0u8; 20]);
    if auth_obj == [0u8; 20]
        && active
        && storage::get_u64(cfg_key.as_slice()) == 0
        && !is_fn_auth_explicit(&[0u8; 20], &SEL_AUTHORIZE_MODULE)
        && (capability != CAP_EQUITY_SETTLEMENT || existing_eq_mod == [0u8; 20])
    {
        // Initial one-time bootstrap binding ONLY by the Charter initializer (never by a non-founder
        // minority director, and never once `CAP_EQUITY_SETTLEMENT` is already bound!)
        let init_by = storage::get_address(KEY_INITIALIZER).unwrap_or([0u8; 20]);
        if caller != init_by {
            return Err(-61);
        }
    } else {
        let req_pol = require_charter_function_auth(&SEL_AUTHORIZE_MODULE)?;
        let action_hash = compute_authorize_module_hash(&module_hps, &capability, active);
        let me = context::self_address();
        verify_and_consume_auth(&registry, &auth_obj, &me, &req_pol, &action_hash, &caller)?;
    }

    storage::set_u64(
        module_auth_key(&module_hps, &capability).as_slice(),
        u64::from(active),
    );
    storage::set_u64(cfg_key.as_slice(), 1);
    if capability == CAP_EQUITY_SETTLEMENT {
        if active {
            storage::set_address(KEY_EQ_SETTLEMENT_MOD, &module_hps);
        } else if existing_eq_mod == module_hps {
            storage::set_address(KEY_EQ_SETTLEMENT_MOD, &[0u8; 20]);
        }
    }

    events::emit(
        &[
            MODULE_AUTHORIZED,
            addr_topic(&module_hps),
            capability,
            addr_topic(&auth_obj),
        ],
        &[u8::from(active)],
    );
    ret::write_bool(true);
    Ok(())
}

/// Returns `true` iff this `CorporateCharter` is `ACTIVE` and `(moduleHps, capability)` is authorized.
fn handle_is_authorized_module(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 || storage::get_u64(KEY_STATE) != CHARTER_STATE_ACTIVE {
        ret::write_bool(false);
        return Ok(());
    }
    let module_hps = args.address(0).ok_or(-3)?;
    let capability = args.bytes32(1).ok_or(-3)?;
    let ok = storage::get_u64(module_auth_key(&module_hps, &capability).as_slice()) == 1;
    ret::write_bool(ok);
    Ok(())
}

fn handle_define_role(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let role_id = args.bytes32(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if role_id == [0u8; 32] {
        return Err(-59);
    }

    let req_pol = require_charter_function_auth(&SEL_DEFINE_ROLE)?;
    let action_hash = compute_define_role_hash(&role_id);
    let me = context::self_address();
    verify_and_consume_auth(&registry, &auth_obj, &me, &req_pol, &action_hash, &caller)?;

    let exp = storage::get_u64(KEY_BOARD_EXPIRY);
    define_role_internal(&role_id, if exp == 0 { 50 } else { exp })?;
    let total_roles = storage::get_u64(KEY_DEFINED_ROLES_COUNT);

    events::emit(
        &[ROLE_DEFINED, role_id, addr_topic(&auth_obj)],
        &total_roles.to_be_bytes(),
    );
    ret::write_u64_word(total_roles);
    Ok(())
}

fn handle_is_role_defined(args: &CalldataReader) -> Result<(), i32> {
    let role_id = args.bytes32(0).ok_or(-3)?;
    ret::write_bool(is_role_defined(&role_id));
    Ok(())
}

fn handle_defined_role_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_DEFINED_ROLES_COUNT));
    Ok(())
}

fn handle_defined_role_at(args: &CalldataReader) -> Result<(), i32> {
    let idx = args.u64(0).ok_or(-3)?;
    let cnt = storage::get_u64(KEY_DEFINED_ROLES_COUNT);
    if idx >= cnt {
        return Err(-62);
    }
    let rid = storage::get_bytes32(defined_role_at_key(idx).as_slice()).ok_or(-62)?;
    ret::write_word(&rid);
    Ok(())
}

fn handle_set_policy(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let target_hps = args.address(0).ok_or(-3)?;
    let policy_id = args.bytes32(1).ok_or(-3)?;
    let raw_spec = args.dynamic_bytes(2).ok_or(-3)?;
    let super_auth = args.address(3).ok_or(-3)?;
    if policy_id == [0u8; 32] {
        return Err(-59);
    }

    let spec = validate_and_verify_spec(&registry, raw_spec)?;
    let me = context::self_address();
    let set_fn_pol =
        get_function_auth(&[0u8; 20], &SEL_SET_FUNCTION_AUTH).unwrap_or(POLICY_SUPER_GOVERNANCE);
    if (target_hps == [0u8; 20] || target_hps == me)
        && (policy_id == POLICY_SUPER_GOVERNANCE
            || policy_id == POLICY_SHAREHOLDER_SUPERMAJORITY
            || policy_id == set_fn_pol)
        && !spec_satisfies_shareholder_super(&spec)
    {
        return Err(ERR_GOVERNANCE_DOWNGRADE);
    }

    let req_pol = require_charter_function_auth(&SEL_SET_POLICY)?;
    let action_hash = compute_set_policy_hash(&target_hps, &policy_id, raw_spec);
    verify_and_consume_auth(&registry, &super_auth, &me, &req_pol, &action_hash, &caller)?;

    store_policy(&target_hps, &policy_id, raw_spec, &spec);
    ret::write_bool(true);
    Ok(())
}

fn handle_deactivate_policy(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let target_hps = args.address(0).ok_or(-3)?;
    let policy_id = args.bytes32(1).ok_or(-3)?;
    let super_auth = args.address(2).ok_or(-3)?;

    let me = context::self_address();
    let set_fn_pol =
        get_function_auth(&[0u8; 20], &SEL_SET_FUNCTION_AUTH).unwrap_or(POLICY_SUPER_GOVERNANCE);
    if (policy_id == POLICY_SUPER_GOVERNANCE || policy_id == set_fn_pol)
        && (target_hps == me || target_hps == [0u8; 20])
    {
        return Err(-61);
    }

    let pk = policy_key(&target_hps, &policy_id);
    if !storage::exists(pk.as_slice()) {
        return Err(-62);
    }

    let req_pol = require_charter_function_auth(&SEL_DEACTIVATE_POLICY)?;
    let action_hash = compute_deactivate_hash(&target_hps, &policy_id);
    verify_and_consume_auth(&registry, &super_auth, &me, &req_pol, &action_hash, &caller)?;

    storage::set(pk.as_slice(), &[]);
    events::emit(&[POLICY_DEACTIVATED, addr_topic(&target_hps), policy_id], &[]);
    ret::write_bool(true);
    Ok(())
}

fn handle_add_director(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let new_director = args.address(0).ok_or(-3)?;
    let super_auth = args.address(1).ok_or(-3)?;

    require_valid_identity(&registry, &new_director)?;

    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_directors(&mut dirs);
    if count >= MAX_MEMBERS_PER_STAGE {
        return Err(-61);
    }
    let mut i = 0;
    while i < count {
        if dirs[i] == new_director {
            return Err(-61);
        }
        i += 1;
    }
    if storage::get_u64(director_pending_key(&new_director).as_slice()) == 1 {
        return Err(-61);
    }

    let req_pol = require_charter_function_auth(&SEL_ADD_DIRECTOR)?;
    let action_hash = compute_add_director_hash(&new_director);
    let me = context::self_address();
    verify_and_consume_auth(&registry, &super_auth, &me, &req_pol, &action_hash, &caller)?;

    let now = context::block_number();
    notify_member_company_social_if_needed(&new_director, None);
    if new_director == caller {
        set_director_consented(&new_director, true);
        events::emit(
            &[DIRECTOR_CONSENTED, addr_topic(&new_director)],
            &now.to_be_bytes(),
        );
    }

    if has_director_consented(&new_director) {
        dirs[count] = new_director;
        let new_count = count + 1;
        let exp = storage::get_u64(KEY_BOARD_EXPIRY);
        save_directors_and_sync_board_policy(&dirs, new_count, if exp == 0 { 50 } else { exp })?;

        events::emit(
            &[DIRECTOR_ADDED, addr_topic(&new_director), addr_topic(&super_auth)],
            &(new_count as u64).to_be_bytes(),
        );
        ret::write_u64_word(new_count as u64);
    } else {
        // Nominee has NOT consented yet — record pending appointment until `consentToDirectorship()` is signed by `new_director`!
        let mut pending = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
        let p_cnt = load_pending_directors(&mut pending);
        if p_cnt >= MAX_MEMBERS_PER_STAGE {
            return Err(-61);
        }
        pending[p_cnt] = new_director;
        save_pending_directors(&pending, p_cnt + 1);
        storage::set_u64(director_pending_key(&new_director).as_slice(), 1);
        storage::set_address(director_pending_auth_key(&new_director).as_slice(), &super_auth);

        events::emit(
            &[
                DIRECTOR_PENDING_CONSENT,
                addr_topic(&new_director),
                addr_topic(&super_auth),
            ],
            &now.to_be_bytes(),
        );
        ret::write_u64_word(count as u64);
    }
    Ok(())
}

fn handle_remove_director(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let director = args.address(0).ok_or(-3)?;
    let super_auth = args.address(1).ok_or(-3)?;

    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_directors(&mut dirs);

    let mut found_idx: Option<usize> = None;
    let mut i = 0;
    while i < count {
        if dirs[i] == director {
            found_idx = Some(i);
            break;
        }
        i += 1;
    }

    let is_pending = storage::get_u64(director_pending_key(&director).as_slice()) == 1;
    if found_idx.is_none() && !is_pending {
        return Err(-62);
    }
    if found_idx.is_some() && count <= 1 {
        return Err(-61);
    }

    let req_pol = require_charter_function_auth(&SEL_REMOVE_DIRECTOR)?;
    let action_hash = compute_remove_director_hash(&director);
    let me = context::self_address();
    verify_and_consume_auth(&registry, &super_auth, &me, &req_pol, &action_hash, &caller)?;

    set_director_consented(&director, false);
    let _ = remove_pending_director(&director);

    let out_count = if let Some(idx) = found_idx {
        let mut j = idx;
        while j + 1 < count {
            dirs[j] = dirs[j + 1];
            j += 1;
        }
        let new_count = count - 1;
        dirs[new_count] = [0u8; 20];
        let exp = storage::get_u64(KEY_BOARD_EXPIRY);
        save_directors_and_sync_board_policy(&dirs, new_count, if exp == 0 { 50 } else { exp })?;
        new_count
    } else {
        count
    };

    events::emit(
        &[DIRECTOR_REMOVED, addr_topic(&director), addr_topic(&super_auth)],
        &(out_count as u64).to_be_bytes(),
    );
    ret::write_u64_word(out_count as u64);
    Ok(())
}

/// Sign personal **Consent to Act as Director** from the calling `Identity` HPS:
/// 1. While `PENDING_RATIFICATION`, records consent so `activateCharter` can transition the
///    `CorporateCharter` to `ACTIVE` once all named Initial Directors have consented and `>= 75%`
///    Shareholders ratify.
/// 2. While `ACTIVE`, if `caller` has an approved `addDirector` appointment awaiting consent
///    (`isPendingDirector(caller) == true`), immediately seats `caller` onto the Board of Directors
///    and emits `DirectorAdded`!
fn handle_consent_to_directorship(_args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_any_state_caller()?;
    let now = context::block_number();

    set_director_consented(&caller, true);
    events::emit(&[DIRECTOR_CONSENTED, addr_topic(&caller)], &now.to_be_bytes());

    if storage::get_u64(KEY_STATE) == CHARTER_STATE_ACTIVE
        && storage::get_u64(director_pending_key(&caller).as_slice()) == 1
    {
        let super_auth =
            storage::get_address(director_pending_auth_key(&caller).as_slice()).unwrap_or([0u8; 20]);
        let _ = remove_pending_director(&caller);

        let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
        let count = load_directors(&mut dirs);
        let mut already = false;
        let mut i = 0;
        while i < count {
            if dirs[i] == caller {
                already = true;
                break;
            }
            i += 1;
        }
        if !already && count < MAX_MEMBERS_PER_STAGE {
            dirs[count] = caller;
            let new_count = count + 1;
            let exp = storage::get_u64(KEY_BOARD_EXPIRY);
            save_directors_and_sync_board_policy(
                &dirs,
                new_count,
                if exp == 0 { 50 } else { exp },
            )?;
            events::emit(
                &[DIRECTOR_ADDED, addr_topic(&caller), addr_topic(&super_auth)],
                &(new_count as u64).to_be_bytes(),
            );
        }
    }
    notify_member_company_social_if_needed(&caller, None);

    ret::write_bool(true);
    Ok(())
}

fn handle_has_director_consented(args: &CalldataReader) -> Result<(), i32> {
    let candidate = args.address(0).ok_or(-3)?;
    ret::write_bool(has_director_consented(&candidate));
    Ok(())
}

fn handle_all_directors_consented(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_bool(count_unconsented_directors() == 0);
    Ok(())
}

fn handle_unconsented_director_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(count_unconsented_directors() as u64);
    Ok(())
}

fn handle_is_director(args: &CalldataReader) -> Result<(), i32> {
    let candidate = args.address(0).ok_or(-3)?;
    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_directors(&mut dirs);
    let mut found = false;
    let mut i = 0;
    while i < count {
        if dirs[i] == candidate {
            found = true;
            break;
        }
        i += 1;
    }
    ret::write_bool(found);
    Ok(())
}

fn handle_director_count(_args: &CalldataReader) -> Result<(), i32> {
    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_directors(&mut dirs);
    ret::write_u64_word(count as u64);
    Ok(())
}

fn handle_director_at(args: &CalldataReader) -> Result<(), i32> {
    let idx = args.u64(0).ok_or(-3)? as usize;
    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_directors(&mut dirs);
    if idx >= count {
        return Err(-62);
    }
    ret::write_address(&dirs[idx]);
    Ok(())
}

fn handle_is_pending_director(args: &CalldataReader) -> Result<(), i32> {
    let candidate = args.address(0).ok_or(-3)?;
    let pending = candidate != [0u8; 20]
        && storage::get_u64(director_pending_key(&candidate).as_slice()) == 1;
    ret::write_bool(pending);
    Ok(())
}

fn handle_pending_director_count(_args: &CalldataReader) -> Result<(), i32> {
    let mut pending = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_pending_directors(&mut pending);
    ret::write_u64_word(count as u64);
    Ok(())
}

fn handle_pending_director_at(args: &CalldataReader) -> Result<(), i32> {
    let idx = args.u64(0).ok_or(-3)? as usize;
    let mut pending = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_pending_directors(&mut pending);
    if idx >= count {
        return Err(-62);
    }
    ret::write_address(&pending[idx]);
    Ok(())
}

fn handle_grant_role(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let role_id = args.bytes32(0).ok_or(-3)?;
    let account = args.address(1).ok_or(-3)?;
    let board_auth = args.address(2).ok_or(-3)?;
    if role_id == [0u8; 32] || account == [0u8; 20] {
        return Err(-59);
    }
    // Constitutional Organs Guard: `ROLE_DIRECTOR` requires Shareholder `addDirector` + `consentToDirectorship`,
    // and `ROLE_SHAREHOLDER` reflects actual share ownership (never Board `grantRole`)!
    if role_id == ROLE_DIRECTOR || role_id == ROLE_SHAREHOLDER {
        return Err(ERR_RESERVED_GOVERNANCE_ROLE);
    }
    if !is_role_defined(&role_id) {
        return Err(ERR_ROLE_NOT_DEFINED);
    }

    require_valid_identity(&registry, &account)?;

    let req_pol = require_charter_function_auth(&SEL_GRANT_ROLE)?;
    let action_hash = compute_grant_role_hash(&role_id, &account);
    let me = context::self_address();
    verify_and_consume_auth(&registry, &board_auth, &me, &req_pol, &action_hash, &caller)?;

    let new_count = grant_role_internal(&role_id, &account)?;
    notify_member_company_social_if_needed(&account, None);
    events::emit(
        &[
            ROLE_GRANTED,
            role_id,
            addr_topic(&account),
            addr_topic(&board_auth),
        ],
        &(new_count as u64).to_be_bytes(),
    );
    ret::write_u64_word(new_count as u64);
    Ok(())
}

fn handle_revoke_role(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let role_id = args.bytes32(0).ok_or(-3)?;
    let account = args.address(1).ok_or(-3)?;
    let board_auth = args.address(2).ok_or(-3)?;
    if role_id == [0u8; 32] || account == [0u8; 20] {
        return Err(-59);
    }
    if role_id == ROLE_DIRECTOR || role_id == ROLE_SHAREHOLDER {
        return Err(ERR_RESERVED_GOVERNANCE_ROLE);
    }
    if !is_role_defined(&role_id) {
        return Err(ERR_ROLE_NOT_DEFINED);
    }

    let req_pol = require_charter_function_auth(&SEL_REVOKE_ROLE)?;
    let action_hash = compute_revoke_role_hash(&role_id, &account);
    let me = context::self_address();
    verify_and_consume_auth(&registry, &board_auth, &me, &req_pol, &action_hash, &caller)?;

    let mut members = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_role_members(&role_id, &mut members);
    let mut found_idx: Option<usize> = None;
    let mut i = 0;
    while i < count {
        if members[i] == account {
            found_idx = Some(i);
            break;
        }
        i += 1;
    }
    let idx = found_idx.ok_or(-62)?;
    let mut j = idx;
    while j + 1 < count {
        members[j] = members[j + 1];
        j += 1;
    }
    let new_count = count - 1;
    members[new_count] = [0u8; 20];
    storage::set_u64(role_has_key(&role_id, &account).as_slice(), 0);
    save_role_members(&role_id, &members, new_count)?;

    events::emit(
        &[
            ROLE_REVOKED,
            role_id,
            addr_topic(&account),
            addr_topic(&board_auth),
        ],
        &(new_count as u64).to_be_bytes(),
    );
    ret::write_u64_word(new_count as u64);
    Ok(())
}

fn handle_has_role(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        ret::write_bool(false);
        return Ok(());
    }
    let Some(registry) = storage::get_address(KEY_REGISTRY) else {
        ret::write_bool(false);
        return Ok(());
    };
    let role_id = args.bytes32(0).ok_or(-3)?;
    let account = args.address(1).ok_or(-3)?;
    ret::write_bool(has_active_role(&registry, &role_id, &account));
    Ok(())
}

fn handle_role_member_count(args: &CalldataReader) -> Result<(), i32> {
    let role_id = args.bytes32(0).ok_or(-3)?;
    let mut members = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_role_members(&role_id, &mut members);
    ret::write_u64_word(count as u64);
    Ok(())
}

fn handle_role_member_at(args: &CalldataReader) -> Result<(), i32> {
    let role_id = args.bytes32(0).ok_or(-3)?;
    let idx = args.u64(1).ok_or(-3)? as usize;
    let mut members = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_role_members(&role_id, &mut members);
    if idx >= count {
        return Err(-62);
    }
    ret::write_address(&members[idx]);
    Ok(())
}

/// Register or amend an authorized share-class `AssetLedger` in this `CorporateCharter` with its
/// per-share voting multiplier (`votesPerShare`) and conversion ratio (`conversionNumer / conversionDenom`)
/// to Common Shares.
fn handle_register_share_class(args: &CalldataReader) -> Result<(), i32> {
    let share_ledger = args.address(0).ok_or(-3)?;
    let votes_per_share = args.u64(1).ok_or(-3)?;
    let conversion_numer = args.u64(2).ok_or(-3)?;
    let conversion_denom = args.u64(3).ok_or(-3)?;
    let super_auth = args.address(4).ok_or(-3)?;

    if share_ledger == [0u8; 20]
        || votes_per_share == 0
        || conversion_numer == 0
        || conversion_denom == 0
    {
        return Err(-59);
    }
    verify_subroutine_pinned_to_self(&share_ledger)?;

    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    let count = load_share_classes(&mut classes);
    let mut existing_idx: Option<usize> = None;
    let mut i = 0;
    while i < count {
        if classes[i].ledger == share_ledger {
            existing_idx = Some(i);
            break;
        }
        i += 1;
    }

    let existing_eq_mod = storage::get_address(KEY_EQ_SETTLEMENT_MOD).unwrap_or([0u8; 20]);
    if super_auth == [0u8; 20]
        && existing_idx.is_none()
        && existing_eq_mod == [0u8; 20]
        && !is_fn_auth_explicit(&[0u8; 20], &SEL_REGISTER_SHARE_CLASS)
    {
        // Initial founder bootstrap registration ONLY before `ShareCapital` (`CAP_EQUITY_SETTLEMENT`) is bound
        // and ONLY by the Charter initializer (never by a non-founder director!).
        let (_registry, caller) = ensure_initialized_any_state_caller()?;
        let init_by = storage::get_address(KEY_INITIALIZER).unwrap_or([0u8; 20]);
        if caller != init_by {
            return Err(-61);
        }
    } else {
        let (registry, caller) = ensure_initialized_and_valid_caller()?;
        let req_pol = require_charter_function_auth(&SEL_REGISTER_SHARE_CLASS)?;
        let action_hash = compute_register_share_class_hash(
            &share_ledger,
            votes_per_share,
            conversion_numer,
            conversion_denom,
        );
        let me = context::self_address();
        verify_and_consume_auth(&registry, &super_auth, &me, &req_pol, &action_hash, &caller)?;
    }

    let spec = ShareClassSpec {
        ledger: share_ledger,
        votes_per_share,
        conversion_numer,
        conversion_denom,
    };
    let new_count = if let Some(idx) = existing_idx {
        classes[idx] = spec;
        count
    } else {
        if count >= MAX_SHARE_CLASSES {
            return Err(-61);
        }
        classes[count] = spec;
        count + 1
    };
    save_share_classes(&classes, new_count);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&votes_per_share.to_be_bytes());
    ev[8..16].copy_from_slice(&conversion_numer.to_be_bytes());
    ev[16..24].copy_from_slice(&conversion_denom.to_be_bytes());
    events::emit(&[SHARE_CLASS_REGISTERED, addr_topic(&share_ledger)], &ev);

    ret::write_u64_word(new_count as u64);
    Ok(())
}

fn handle_share_class_count(_args: &CalldataReader) -> Result<(), i32> {
    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    let count = load_share_classes(&mut classes);
    ret::write_u64_word(count as u64);
    Ok(())
}

fn handle_get_share_class(args: &CalldataReader) -> Result<(), i32> {
    let idx = args.u64(0).ok_or(-3)? as usize;
    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    let count = load_share_classes(&mut classes);
    if idx >= count {
        return Err(-62);
    }
    let c = &classes[idx];
    let mut out = [0u8; 128];
    out[12..32].copy_from_slice(&c.ledger);
    out[56..64].copy_from_slice(&c.votes_per_share.to_be_bytes());
    out[88..96].copy_from_slice(&c.conversion_numer.to_be_bytes());
    out[120..128].copy_from_slice(&c.conversion_denom.to_be_bytes());
    ret::write(&out);
    Ok(())
}

/// Tabulate a shareholder's combined voting power and converted common-share equivalent across ALL
/// share-class `AssetLedger`s registered in this `CorporateCharter`:
/// Returns `(voterVotingPower, totalCompanyVotingPower, requiredSuperMajorityPower, voterConvertedCommonShares)`.
fn handle_shareholder_voting_power(args: &CalldataReader) -> Result<(), i32> {
    let voter = args.address(0).ok_or(-3)?;
    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    let count = load_share_classes(&mut classes);

    let mut voter_power = 0u64;
    let mut total_power = 0u64;
    let mut voter_common = 0u64;

    let mut i = 0;
    while i < count {
        let c = &classes[i];
        let bal_cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") })
            .push_address(&voter);
        let bal = call::static_call_u64(&c.ledger, bal_cd.as_slice()).unwrap_or(0);
        let sup_cd = CallEncoder::<16>::new(const { selector("totalOutstanding()") });
        let supply = call::static_call_u64(&c.ledger, sup_cd.as_slice()).unwrap_or(0);

        voter_power = voter_power.saturating_add(c.voting_power(bal));
        total_power = total_power.saturating_add(c.voting_power(supply));
        voter_common = voter_common.saturating_add(c.converted_common_shares(bal));
        i += 1;
    }

    let required_supermajority = if total_power == 0 {
        0
    } else {
        (total_power.saturating_mul(75).saturating_add(99)) / 100
    };

    let mut out = [0u8; 128];
    out[24..32].copy_from_slice(&voter_power.to_be_bytes());
    out[56..64].copy_from_slice(&total_power.to_be_bytes());
    out[88..96].copy_from_slice(&required_supermajority.to_be_bytes());
    out[120..128].copy_from_slice(&voter_common.to_be_bytes());
    ret::write(&out);
    Ok(())
}

/// Returns `(uint64 holderConvertedCommonShares, uint64 companyTotalConvertedCommonShares)` summed
/// across all authorized share classes in this `CorporateCharter`.
fn handle_converted_common_totals(args: &CalldataReader) -> Result<(), i32> {
    let shareholder = args.address(0).ok_or(-3)?;
    let (holder_common, total_common) = compute_converted_common_totals(&shareholder);
    let mut out = [0u8; 64];
    out[24..32].copy_from_slice(&holder_common.to_be_bytes());
    out[56..64].copy_from_slice(&total_common.to_be_bytes());
    ret::write(&out);
    Ok(())
}

fn resolve_policy_into(
    target_hps: &[u8; 20],
    policy_id: &[u8; 32],
    buf: &mut [u8; MAX_ENCODED_POLICY_BYTES],
) -> Option<usize> {
    let pk = policy_key(target_hps, policy_id);
    if let Some(n) = storage::get_into(pk.as_slice(), buf) {
        if n <= MAX_ENCODED_POLICY_BYTES {
            return Some(n);
        }
    }
    if *target_hps != [0u8; 20] {
        let global_pk = policy_key(&[0u8; 20], policy_id);
        if let Some(n) = storage::get_into(global_pk.as_slice(), buf) {
            if n <= MAX_ENCODED_POLICY_BYTES {
                return Some(n);
            }
        }
    }
    None
}

fn handle_get_policy_raw(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-57);
    }
    let target_hps = args.address(0).ok_or(-3)?;
    let policy_id = args.bytes32(1).ok_or(-3)?;
    let mut buf = [0u8; MAX_ENCODED_POLICY_BYTES];
    let n = resolve_policy_into(&target_hps, &policy_id, &mut buf).ok_or(-62)?;
    ret::write_abi_bytes(&buf[..n]);
    Ok(())
}

/// Constitutional validation gate invoked before enacting any Share Transfer (`POLICY_SHARE_TRANSFER_AUCTION`)
/// or New Share Issuance (`POLICY_SHARE_ISSUANCE_AUCTION`) `Authorization` (`authObj`):
/// - Rejects with `ERR_CHARTER_NOT_ACTIVE (-91)` if this `CorporateCharter` is not `ACTIVE`.
/// - Rejects with `ERR_NO_BIDS_IN_STAGE (-97)` if the Bids Stage expired without `>= 1` active bid!
fn handle_validate_capital_process_auth(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 || storage::get_u64(KEY_STATE) != CHARTER_STATE_ACTIVE {
        return Err(ERR_CHARTER_NOT_ACTIVE);
    }
    let auth_obj = args.address(0).ok_or(-3)?;
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-57)?;
    require_valid_authorization_hps(&registry, &auth_obj)?;

    let chr_cd = CallEncoder::<16>::new(const { selector("charter()") });
    let raw_chr = call::static_call_raw(&auth_obj, chr_cd.as_slice())?;
    if raw_chr.len() < 32 || raw_chr[12..32] != context::self_address() {
        return Err(-19);
    }

    let pol_cd = CallEncoder::<16>::new(const { selector("policyId()") });
    let raw_pol = call::static_call_raw(&auth_obj, pol_cd.as_slice())?;
    if raw_pol.len() < 32 {
        return Err(ERR_POLICY_INVALID);
    }
    let mut pid = [0u8; 32];
    pid.copy_from_slice(&raw_pol[0..32]);
    if pid != POLICY_SHARE_TRANSFER_AUCTION && pid != POLICY_SHARE_ISSUANCE_AUCTION {
        return Err(ERR_POLICY_INVALID);
    }

    let failed_cd = CallEncoder::<16>::new(const { selector("hasFailedBidsStage()") });
    if matches!(call::static_call_bool(&auth_obj, failed_cd.as_slice()), Ok(true)) {
        return Err(ERR_NO_BIDS_IN_STAGE);
    }

    let bids_cd = CallEncoder::<16>::new(const { selector("activeStep1BidCount()") });
    if call::static_call_u64(&auth_obj, bids_cd.as_slice()).unwrap_or(0) == 0 {
        return Err(ERR_NO_BIDS_IN_STAGE);
    }

    // For Equity Financing (`POLICY_SHARE_ISSUANCE_AUCTION` with `isEquityFinancing == 1`),
    // constitutionally enforce `subscribedAtOrAboveOffer >= targetShares` AND verify `preMoneyCommon`
    // matches live company `convertedCommonTotals` (preventing concurrent/stale-snapshot double dilution)!
    if pid == POLICY_SHARE_ISSUANCE_AUCTION {
        let eq_cd = CallEncoder::<16>::new(const { selector("equityFinancingTerms()") });
        if let Ok(eq_raw) = call::static_call_raw(&auth_obj, eq_cd.as_slice()) {
            if eq_raw.len() >= 9 * 32 {
                let mut w_flag = [0u8; 8];
                let mut w_pre = [0u8; 8];
                let mut w_tgt = [0u8; 8];
                let mut w_sub = [0u8; 8];
                w_flag.copy_from_slice(&eq_raw[24..32]);
                w_pre.copy_from_slice(&eq_raw[7 * 32 + 24..8 * 32]);
                w_tgt.copy_from_slice(&eq_raw[5 * 32 + 24..6 * 32]);
                w_sub.copy_from_slice(&eq_raw[8 * 32 + 24..9 * 32]);
                let is_eqf = u64::from_be_bytes(w_flag);
                let pre_snap = u64::from_be_bytes(w_pre);
                let tgt_sh = u64::from_be_bytes(w_tgt);
                let sub_sh = u64::from_be_bytes(w_sub);
                if is_eqf == 1 && (tgt_sh == 0 || sub_sh < tgt_sh) {
                    return Err(ERR_NO_BIDS_IN_STAGE);
                }
                if is_eqf == 1 && pre_snap > 0 {
                    let (_, live_total_common) = compute_converted_common_totals(&[0u8; 20]);
                    if live_total_common > 0 && live_total_common != pre_snap {
                        return Err(ERR_STALE_CAPITAL_SNAPSHOT);
                    }
                }
            }
        }
    }

    let ready_cd = CallEncoder::<16>::new(const { selector("isReadyToConsume()") });
    if !matches!(call::static_call_bool(&auth_obj, ready_cd.as_slice()), Ok(true)) {
        return Err(-62);
    }

    ret::write_bool(true);
    Ok(())
}

fn sha_signed_charter_key(account: &[u8; 20]) -> KeyBuilder<36> {
    KeyBuilder::<36>::new().push(b"chr:sha:").push(account)
}

fn require_equity_settlement_module() -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 || storage::get_u64(KEY_STATE) != CHARTER_STATE_ACTIVE {
        return Err(ERR_CHARTER_NOT_ACTIVE);
    }
    let caller = context::msg_sender();
    if storage::get_u64(module_auth_key(&caller, &CAP_EQUITY_SETTLEMENT).as_slice()) != 1 {
        return Err(ERR_UNAUTHORIZED_MODULE);
    }
    Ok(())
}

fn handle_sha_document_hash(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_word(&compute_sha_doc_hash(&context::self_address()));
    Ok(())
}

fn handle_has_signed_sha(args: &CalldataReader) -> Result<(), i32> {
    let who = args.address(0).ok_or(-3)?;
    let signed = storage::get_u64(sha_signed_charter_key(&who).as_slice()) == 1
        || storage::get_u64(role_has_key(&ROLE_SHAREHOLDER, &who).as_slice()) == 1;
    ret::write_bool(signed);
    Ok(())
}

fn handle_sign_sha_direct(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let sha_hash = args.bytes32(0).ok_or(-3)?;
    let expected = compute_sha_doc_hash(&context::self_address());
    if sha_hash != expected {
        return Err(ERR_SHA_SIGNATURE_REQUIRED);
    }
    // Only actual shareholders holding > 0 shares may self-record SHA directly on `CorporateCharter`
    // (new investors in Step 5 record SHA atomically via `ShareCapital.signShareholdersAgreementAndClaimShares`)!
    let (holder_common, _) = compute_converted_common_totals(&caller);
    if holder_common == 0 {
        return Err(ERR_NOT_EXISTING_SHAREHOLDER);
    }
    storage::set_u64(sha_signed_charter_key(&caller).as_slice(), 1);
    if is_role_defined(&ROLE_SHAREHOLDER)
        && storage::get_u64(role_has_key(&ROLE_SHAREHOLDER, &caller).as_slice()) == 0
    {
        let _ = grant_role_internal(&ROLE_SHAREHOLDER, &caller);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_treasury_account(_args: &CalldataReader) -> Result<(), i32> {
    let tr = storage::get_address(KEY_TREASURY)
        .or_else(|| storage::get_address(KEY_INITIALIZER))
        .unwrap_or([0u8; 20]);
    ret::write_address(&tr);
    Ok(())
}

/// Bind this `CorporateCharter`'s own `BODY_CORPORATE` `Identity` HFS (`personType == 2`,
/// `corporateCharter() == self_address()`) once during pending ratification, setting it as
/// both `corporateIdentity()` and initial `treasuryAccount()`.
fn handle_bind_corporate_identity(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-57);
    }
    if storage::get_u64(KEY_STATE) != CHARTER_STATE_PENDING_RATIFICATION {
        return Err(ERR_CHARTER_ALREADY_ACTIVE);
    }
    if storage::get_address(KEY_CORP_IDENTITY).unwrap_or([0u8; 20]) != [0u8; 20] {
        return Err(-61);
    }
    let init_by = storage::get_address(KEY_INITIALIZER).unwrap_or([0u8; 20]);
    if context::msg_sender() != init_by {
        return Err(-61);
    }
    let corp_id = args.address(0).ok_or(-3)?;
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-57)?;
    require_provisioned_or_valid_identity(&registry, &corp_id)?;

    let chr_q = CallEncoder::<16>::new(const { selector("corporateCharter()") });
    let Ok(raw) = call::static_call_raw(&corp_id, chr_q.as_slice()) else {
        return Err(ERR_CHARTER_MISMATCH);
    };
    if raw.len() < 32 || &raw[12..32] != &context::self_address() {
        return Err(ERR_CHARTER_MISMATCH);
    }

    let old_treas = storage::get_address(KEY_TREASURY).unwrap_or([0u8; 20]);
    storage::set_address(KEY_CORP_IDENTITY, &corp_id);
    storage::set_address(KEY_TREASURY, &corp_id);
    events::emit(
        &[TREASURY_UPDATED, addr_topic(&old_treas), addr_topic(&corp_id)],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_corporate_identity(_args: &CalldataReader) -> Result<(), i32> {
    let cid = storage::get_address(KEY_CORP_IDENTITY).unwrap_or([0u8; 20]);
    ret::write_address(&cid);
    Ok(())
}

fn compute_exec_corp_identity_hash(target: &[u8; 20], sub_cd: &[u8]) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &ACTION_EXEC_CORP_IDENTITY)
        .push_address(target)
        .push_bytes_digest(sub_cd)
        .finish()
}

fn compute_exec_batch_corp_identity_hash(packed_calls: &[u8]) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &ACTION_EXEC_CORP_IDENTITY)
        .push_address(&[0u8; 20])
        .push_bytes_digest(packed_calls)
        .finish()
}

fn get_explicit_target_function_auth(target_hps: &[u8; 20], fn_selector: &[u8; 4]) -> Option<[u8; 32]> {
    let me = context::self_address();
    if target_hps == &me || *target_hps == [0u8; 20] {
        return None;
    }
    if let Some(p) = storage::get_bytes32(fn_auth_key(target_hps, fn_selector).as_slice()) {
        if p != [0u8; 32] {
            return Some(p);
        }
    }
    None
}

fn is_local_active_director_or_officer(registry: &[u8; 20], actor: &[u8; 20]) -> bool {
    if has_active_role(registry, &ROLE_DIRECTOR, actor) && has_director_consented(actor) {
        return true;
    }
    let roles: [&[u8; 32]; 5] = [
        &ROLE_CEO,
        &ROLE_COO,
        &ROLE_CTO,
        &ROLE_TREASURY_MANAGER,
        &ROLE_DATA_ROOM_ADMIN,
    ];
    let mut i = 0usize;
    while i < roles.len() {
        if has_active_role(registry, roles[i], actor) {
            return true;
        }
        i += 1;
    }
    false
}

fn handle_hash_execute_as_corporate_identity(args: &CalldataReader) -> Result<(), i32> {
    let target = args.address(0).ok_or(-3)?;
    let sub_cd = args.dynamic_bytes(1).ok_or(-3)?;
    ret::write_word(&compute_exec_corp_identity_hash(&target, sub_cd));
    Ok(())
}

fn handle_hash_execute_batch_as_corporate_identity(args: &CalldataReader) -> Result<(), i32> {
    let packed_calls = args.dynamic_bytes(0).ok_or(-3)?;
    ret::write_word(&compute_exec_batch_corp_identity_hash(packed_calls));
    Ok(())
}

/// Canonical corporate action gateway:
/// Always invoked by a Director / Officer's personal `Persona` (`Identity` HFS) on `CorporateCharter`,
/// optionally passing a finalized `Authorization` HFS (`authObj`, or `ZERO_ADDR` for 1-of-1 quorum /
/// routine officer actions). `CorporateCharter` verifies governance authority and drives its bound
/// `BODY_CORPORATE` `Identity` HFS (`corporateIdentity()`) to invoke `target` (`msg.sender == corpId`).
fn handle_execute_as_corporate_identity(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let corp_id = storage::get_address(KEY_CORP_IDENTITY).unwrap_or([0u8; 20]);
    let me = context::self_address();
    if corp_id == [0u8; 20] {
        return Err(-61);
    }
    let target = args.address(0).ok_or(-3)?;
    let sub_cd = args.dynamic_bytes(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;
    if target == [0u8; 20] || target == me || target == corp_id || sub_cd.len() < 4 {
        return Err(-59);
    }
    let sel = [sub_cd[0], sub_cd[1], sub_cd[2], sub_cd[3]];
    let explicit_pol = get_explicit_target_function_auth(&target, &sel);

    if auth_obj != [0u8; 20] {
        let req_pol = explicit_pol.unwrap_or(POLICY_BOARD_RESOLUTION);
        let action_hash = compute_exec_corp_identity_hash(&target, sub_cd);
        verify_and_consume_auth(&registry, &auth_obj, &me, &req_pol, &action_hash, &caller)?;
    } else if let Some(req_pol) = explicit_pol {
        verify_direct_single_actor_quorum(&registry, &me, &req_pol, &caller)?;
    } else if !is_local_active_director_or_officer(&registry, &caller) {
        return Err(ERR_NOT_ACTIVE_DIRECTOR);
    }

    let pad = (32 - (sub_cd.len() % 32)) % 32;
    let total_len = 4 + 64 + 32 + sub_cd.len() + pad;
    if total_len > MAX_CORP_FWD_BUF {
        return Err(-59);
    }
    let out_slice = unsafe {
        CORP_FWD_BUF[..total_len].fill(0);
        CORP_FWD_BUF[0..4].copy_from_slice(&const { selector("execute(address,bytes)") });
        CORP_FWD_BUF[16..36].copy_from_slice(&target);
        CORP_FWD_BUF[60..68].copy_from_slice(&64u64.to_be_bytes());
        CORP_FWD_BUF[92..100].copy_from_slice(&(sub_cd.len() as u64).to_be_bytes());
        CORP_FWD_BUF[100..100 + sub_cd.len()].copy_from_slice(sub_cd);
        call::call_raw(&corp_id, &CORP_FWD_BUF[..total_len])?
    };
    ret::write(out_slice);
    events::emit(
        &[
            CORP_IDENTITY_EXECUTED,
            addr_topic(&corp_id),
            addr_topic(&caller),
            addr_topic(&auth_obj),
        ],
        &1u64.to_be_bytes(),
    );
    Ok(())
}

/// Atomic all-or-nothing batch execution gateway via `CorporateCharter -> corporateIdentity().executeBatch(...)`.
fn handle_execute_batch_as_corporate_identity(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let corp_id = storage::get_address(KEY_CORP_IDENTITY).unwrap_or([0u8; 20]);
    let me = context::self_address();
    if corp_id == [0u8; 20] {
        return Err(-61);
    }
    let packed_calls = args.dynamic_bytes(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if packed_calls.len() < 2 {
        return Err(-59);
    }
    let count = u16::from_be_bytes([packed_calls[0], packed_calls[1]]) as usize;
    if count == 0 || count > 16 {
        return Err(-59);
    }

    let mut scan = 2usize;
    let mut idx = 0usize;
    let mut needs_super = false;
    let mut common_explicit_pol: Option<[u8; 32]> = None;
    let mut mixed_explicit_pol = false;
    let mut has_unmapped_call = false;

    while idx < count {
        if scan + 24 > packed_calls.len() {
            return Err(-59);
        }
        let mut target = [0u8; 20];
        target.copy_from_slice(&packed_calls[scan..scan + 20]);
        let cd_len = u32::from_be_bytes([
            packed_calls[scan + 20],
            packed_calls[scan + 21],
            packed_calls[scan + 22],
            packed_calls[scan + 23],
        ]) as usize;
        if cd_len < 4
            || scan + 24 + cd_len > packed_calls.len()
            || target == [0u8; 20]
            || target == me
            || target == corp_id
        {
            return Err(-59);
        }
        let sel = [
            packed_calls[scan + 24],
            packed_calls[scan + 25],
            packed_calls[scan + 26],
            packed_calls[scan + 27],
        ];
        if let Some(pol) = get_explicit_target_function_auth(&target, &sel) {
            if pol == POLICY_SHAREHOLDER_SUPERMAJORITY || pol == POLICY_SUPER_GOVERNANCE {
                needs_super = true;
            }
            match common_explicit_pol {
                None => common_explicit_pol = Some(pol),
                Some(prev) if prev != pol => mixed_explicit_pol = true,
                _ => {}
            }
            if auth_obj == [0u8; 20] {
                verify_direct_single_actor_quorum(&registry, &me, &pol, &caller)?;
            }
        } else {
            has_unmapped_call = true;
        }
        scan += 24 + cd_len;
        idx += 1;
    }
    if scan != packed_calls.len() {
        return Err(-59);
    }

    if auth_obj != [0u8; 20] {
        let req_pol = if needs_super {
            POLICY_SHAREHOLDER_SUPERMAJORITY
        } else if !has_unmapped_call && !mixed_explicit_pol {
            common_explicit_pol.unwrap_or(POLICY_BOARD_RESOLUTION)
        } else {
            POLICY_BOARD_RESOLUTION
        };
        let action_hash = compute_exec_batch_corp_identity_hash(packed_calls);
        verify_and_consume_auth(&registry, &auth_obj, &me, &req_pol, &action_hash, &caller)?;
    } else if has_unmapped_call && !is_local_active_director_or_officer(&registry, &caller) {
        return Err(ERR_NOT_ACTIVE_DIRECTOR);
    }

    let pad = (32 - (packed_calls.len() % 32)) % 32;
    let total_len = 4 + 32 + 32 + packed_calls.len() + pad;
    if total_len > MAX_CORP_FWD_BUF {
        return Err(-59);
    }
    let out_slice = unsafe {
        CORP_FWD_BUF[..total_len].fill(0);
        CORP_FWD_BUF[0..4].copy_from_slice(&const { selector("executeBatch(bytes)") });
        CORP_FWD_BUF[28..36].copy_from_slice(&32u64.to_be_bytes());
        CORP_FWD_BUF[60..68].copy_from_slice(&(packed_calls.len() as u64).to_be_bytes());
        CORP_FWD_BUF[68..68 + packed_calls.len()].copy_from_slice(packed_calls);
        call::call_raw(&corp_id, &CORP_FWD_BUF[..total_len])?
    };
    ret::write(out_slice);
    events::emit(
        &[
            CORP_IDENTITY_EXECUTED,
            addr_topic(&corp_id),
            addr_topic(&caller),
            addr_topic(&auth_obj),
        ],
        &(count as u64).to_be_bytes(),
    );
    Ok(())
}

/// Forward a PQ/ECIES corporate officer key envelope update through `CorporateCharter -> corporateIdentity()`.
fn handle_set_corporate_officer_key_seal(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    if !is_local_active_director_or_officer(&registry, &caller) {
        return Err(ERR_NOT_ACTIVE_DIRECTOR);
    }
    let corp_id = storage::get_address(KEY_CORP_IDENTITY).unwrap_or([0u8; 20]);
    if corp_id == [0u8; 20] {
        return Err(-61);
    }
    let officer_id = args.address(0).ok_or(-3)?;
    let sealed_bytes = args.dynamic_bytes(1).ok_or(-3)?;
    if officer_id == [0u8; 20] {
        return Err(-59);
    }
    let pad = (32 - (sealed_bytes.len() % 32)) % 32;
    let total_len = 4 + 64 + 32 + sealed_bytes.len() + pad;
    if total_len > MAX_CORP_FWD_BUF {
        return Err(-59);
    }
    let out_slice = unsafe {
        CORP_FWD_BUF[..total_len].fill(0);
        CORP_FWD_BUF[0..4]
            .copy_from_slice(&const { selector("setCorporateOfficerKeySeal(address,bytes)") });
        CORP_FWD_BUF[16..36].copy_from_slice(&officer_id);
        CORP_FWD_BUF[60..68].copy_from_slice(&64u64.to_be_bytes());
        CORP_FWD_BUF[92..100].copy_from_slice(&(sealed_bytes.len() as u64).to_be_bytes());
        CORP_FWD_BUF[100..100 + sealed_bytes.len()].copy_from_slice(sealed_bytes);
        call::call_raw(&corp_id, &CORP_FWD_BUF[..total_len])?
    };
    ret::write(out_slice);
    Ok(())
}

fn handle_set_treasury_account(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let new_treasury = args.address(0).ok_or(-3)?;
    let super_auth = args.address(1).ok_or(-3)?;
    require_valid_identity(&registry, &new_treasury)?;

    let req_pol = require_charter_function_auth(&SEL_SET_TREASURY)?;
    let action_hash = compute_set_treasury_hash(&new_treasury);
    let me = context::self_address();
    verify_and_consume_auth(&registry, &super_auth, &me, &req_pol, &action_hash, &caller)?;

    storage::set_address(KEY_TREASURY, &new_treasury);
    events::emit(
        &[
            TREASURY_UPDATED,
            addr_topic(&new_treasury),
            addr_topic(&super_auth),
        ],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_hash_set_treasury_account(args: &CalldataReader) -> Result<(), i32> {
    let new_treasury = args.address(0).ok_or(-3)?;
    ret::write_word(&compute_set_treasury_hash(&new_treasury));
    Ok(())
}

fn compute_set_accounting_ledger_hash(
    accounting_ledger: &[u8; 20],
    hfs_registry: &[u8; 20],
) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &ACTION_SET_ACCOUNTING_LEDGER)
        .push_address(accounting_ledger)
        .push_address(hfs_registry)
        .finish()
}

fn handle_accounting_ledger(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_ACCOUNTING_LEDGER).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_hfs_registry(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_hash_set_accounting_ledger(args: &CalldataReader) -> Result<(), i32> {
    let acc = args.address(0).ok_or(-3)?;
    let hfs_reg = args.address(1).ok_or(-3)?;
    ret::write_word(&compute_set_accounting_ledger_hash(&acc, &hfs_reg));
    Ok(())
}

/// Pin a canonical IFRS `AccountingLedger` (and optional `HfsRegistry` module `code_hash` root of
/// trust) to this `CorporateCharter`, syncing `treasuryAccount()` to `AccountingLedger.treasuryIdentity()`.
fn handle_set_accounting_ledger(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_any_state_caller()?;
    let accounting_ledger = args.address(0).ok_or(-3)?;
    let hfs_registry = args.address(1).ok_or(-3)?;
    let super_auth = args.address(2).ok_or(-3)?;
    if accounting_ledger == [0u8; 20] {
        return Err(-59);
    }

    verify_subroutine_pinned_to_self(&accounting_ledger)?;
    if hfs_registry != [0u8; 20] {
        let _ =
            require_approved_hfs_code_hash(&hfs_registry, &HFS_TYPE_IFRS_LEDGER, &accounting_ledger)?;
    }

    let existing_acc = storage::get_address(KEY_ACCOUNTING_LEDGER).unwrap_or([0u8; 20]);
    if super_auth == [0u8; 20]
        && existing_acc == [0u8; 20]
        && !is_fn_auth_explicit(&[0u8; 20], &SEL_SET_ACCOUNTING_LEDGER)
    {
        let init_by = storage::get_address(KEY_INITIALIZER).unwrap_or([0u8; 20]);
        if caller != init_by {
            return Err(-61);
        }
    } else {
        if storage::get_u64(KEY_STATE) != CHARTER_STATE_ACTIVE {
            return Err(ERR_CHARTER_NOT_ACTIVE);
        }
        let req_pol = require_charter_function_auth(&SEL_SET_ACCOUNTING_LEDGER)?;
        let action_hash = compute_set_accounting_ledger_hash(&accounting_ledger, &hfs_registry);
        let me = context::self_address();
        verify_and_consume_auth(&registry, &super_auth, &me, &req_pol, &action_hash, &caller)?;
    }

    // Sync `treasuryAccount()` directly to `accountingLedger.treasuryIdentity()` if exposed!
    let tr_cd = CallEncoder::<16>::new(const { selector("treasuryIdentity()") });
    if let Ok(raw_tr) = call::static_call_raw(&accounting_ledger, tr_cd.as_slice()) {
        if raw_tr.len() >= 32 {
            let mut tr = [0u8; 20];
            tr.copy_from_slice(&raw_tr[12..32]);
            if tr != [0u8; 20] {
                require_valid_identity(&registry, &tr)?;
                storage::set_address(KEY_TREASURY, &tr);
            }
        }
    }

    storage::set_address(KEY_ACCOUNTING_LEDGER, &accounting_ledger);
    if hfs_registry != [0u8; 20] {
        storage::set_address(KEY_HFS_REGISTRY, &hfs_registry);
    }
    events::emit(
        &[
            ACCOUNTING_LEDGER_SET,
            addr_topic(&accounting_ledger),
            addr_topic(&hfs_registry),
            addr_topic(&super_auth),
        ],
        &[],
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_equity_settlement_module(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 || storage::get_u64(KEY_STATE) != CHARTER_STATE_ACTIVE {
        ret::write_address(&[0u8; 20]);
        return Ok(());
    }
    let m = storage::get_address(KEY_EQ_SETTLEMENT_MOD).unwrap_or([0u8; 20]);
    let ok = m != [0u8; 20] && storage::get_u64(module_auth_key(&m, &CAP_EQUITY_SETTLEMENT).as_slice()) == 1;
    ret::write_address(if ok { &m } else { &[0u8; 20] });
    Ok(())
}

fn handle_get_share_class_by_ledger(args: &CalldataReader) -> Result<(), i32> {
    let ledger = args.address(0).ok_or(-3)?;
    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    let count = load_share_classes(&mut classes);
    let mut out = [0u8; 128];
    let mut i = 0;
    while i < count {
        if classes[i].ledger == ledger {
            out[31] = 1;
            out[56..64].copy_from_slice(&classes[i].votes_per_share.to_be_bytes());
            out[88..96].copy_from_slice(&classes[i].conversion_numer.to_be_bytes());
            out[120..128].copy_from_slice(&classes[i].conversion_denom.to_be_bytes());
            break;
        }
        i += 1;
    }
    ret::write(&out);
    Ok(())
}

fn handle_module_record_sha(args: &CalldataReader) -> Result<(), i32> {
    require_equity_settlement_module()?;
    let shareholder = args.address(0).ok_or(-3)?;
    let sha_hash = args.bytes32(1).ok_or(-3)?;
    if shareholder == [0u8; 20] || sha_hash != compute_sha_doc_hash(&context::self_address()) {
        return Err(ERR_SHA_SIGNATURE_REQUIRED);
    }
    storage::set_u64(sha_signed_charter_key(&shareholder).as_slice(), 1);
    if is_role_defined(&ROLE_SHAREHOLDER)
        && storage::get_u64(role_has_key(&ROLE_SHAREHOLDER, &shareholder).as_slice()) == 0
    {
        let _ = grant_role_internal(&ROLE_SHAREHOLDER, &shareholder);
    }
    ret::write_bool(true);
    Ok(())
}

fn handle_module_ensure_share_class(args: &CalldataReader) -> Result<(), i32> {
    require_equity_settlement_module()?;
    let share_ledger = args.address(0).ok_or(-3)?;
    let votes_per_share = args.u64(1).ok_or(-3)?;
    let conversion_numer = args.u64(2).ok_or(-3)?;
    let conversion_denom = args.u64(3).ok_or(-3)?;
    if share_ledger == [0u8; 20]
        || votes_per_share == 0
        || conversion_numer == 0
        || conversion_denom == 0
    {
        return Err(-59);
    }
    verify_subroutine_pinned_to_self(&share_ledger)?;

    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    let count = load_share_classes(&mut classes);
    let mut i = 0;
    while i < count {
        if classes[i].ledger == share_ledger {
            ret::write_u64_word(count as u64);
            return Ok(());
        }
        i += 1;
    }
    if count >= MAX_SHARE_CLASSES {
        return Err(-61);
    }
    classes[count] = ShareClassSpec {
        ledger: share_ledger,
        votes_per_share,
        conversion_numer,
        conversion_denom,
    };
    let new_count = count + 1;
    save_share_classes(&classes, new_count);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&votes_per_share.to_be_bytes());
    ev[8..16].copy_from_slice(&conversion_numer.to_be_bytes());
    ev[16..24].copy_from_slice(&conversion_denom.to_be_bytes());
    events::emit(&[SHARE_CLASS_REGISTERED, addr_topic(&share_ledger)], &ev);

    ret::write_u64_word(new_count as u64);
    Ok(())
}

fn share_class_label_key(ledger: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"chr:scl:").push(ledger)
}

fn handle_module_set_share_class_label(args: &CalldataReader) -> Result<(), i32> {
    require_equity_settlement_module()?;
    let share_ledger = args.address(0).ok_or(-3)?;
    let label = args.bytes32(1).ok_or(-3)?;
    if share_ledger == [0u8; 20] {
        return Err(-59);
    }
    storage::set(share_class_label_key(&share_ledger).as_slice(), &label);
    ret::write_bool(true);
    Ok(())
}

fn handle_share_class_label(args: &CalldataReader) -> Result<(), i32> {
    let share_ledger = args.address(0).ok_or(-3)?;
    let lbl = storage::get_bytes32(share_class_label_key(&share_ledger).as_slice())
        .unwrap_or([0u8; 32]);
    ret::write_word(&lbl);
    Ok(())
}

fn handle_has_policy(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        ret::write_bool(false);
        return Ok(());
    }
    let target_hps = args.address(0).ok_or(-3)?;
    let policy_id = args.bytes32(1).ok_or(-3)?;
    let pk = policy_key(&target_hps, &policy_id);
    let found = storage::exists(pk.as_slice())
        || (target_hps != [0u8; 20]
            && storage::exists(policy_key(&[0u8; 20], &policy_id).as_slice()));
    ret::write_bool(found);
    Ok(())
}

fn handle_identity_registry(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_REGISTRY).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_hash_activate_charter(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_word(&compute_activate_charter_hash());
    Ok(())
}

fn handle_hash_set_function_auth(args: &CalldataReader) -> Result<(), i32> {
    let target_hps = args.address(0).ok_or(-3)?;
    let fn_selector = args.bytes4(1).ok_or(-3)?;
    let policy_id = args.bytes32(2).ok_or(-3)?;
    ret::write_word(&compute_set_function_auth_hash(
        &target_hps,
        &fn_selector,
        &policy_id,
    ));
    Ok(())
}

fn handle_hash_authorize_module(args: &CalldataReader) -> Result<(), i32> {
    let module_hps = args.address(0).ok_or(-3)?;
    let capability = args.bytes32(1).ok_or(-3)?;
    let active = args.bool(2).ok_or(-3)?;
    ret::write_word(&compute_authorize_module_hash(
        &module_hps,
        &capability,
        active,
    ));
    Ok(())
}

fn handle_hash_define_role(args: &CalldataReader) -> Result<(), i32> {
    let role_id = args.bytes32(0).ok_or(-3)?;
    ret::write_word(&compute_define_role_hash(&role_id));
    Ok(())
}

fn handle_hash_set_policy(args: &CalldataReader) -> Result<(), i32> {
    let target_hps = args.address(0).ok_or(-3)?;
    let policy_id = args.bytes32(1).ok_or(-3)?;
    let raw_spec = args.dynamic_bytes(2).ok_or(-3)?;
    ret::write_word(&compute_set_policy_hash(&target_hps, &policy_id, raw_spec));
    Ok(())
}

fn handle_hash_deactivate_policy(args: &CalldataReader) -> Result<(), i32> {
    let target_hps = args.address(0).ok_or(-3)?;
    let policy_id = args.bytes32(1).ok_or(-3)?;
    ret::write_word(&compute_deactivate_hash(&target_hps, &policy_id));
    Ok(())
}

fn handle_hash_add_director(args: &CalldataReader) -> Result<(), i32> {
    let director = args.address(0).ok_or(-3)?;
    ret::write_word(&compute_add_director_hash(&director));
    Ok(())
}

fn handle_hash_remove_director(args: &CalldataReader) -> Result<(), i32> {
    let director = args.address(0).ok_or(-3)?;
    ret::write_word(&compute_remove_director_hash(&director));
    Ok(())
}

fn handle_hash_grant_role(args: &CalldataReader) -> Result<(), i32> {
    let role_id = args.bytes32(0).ok_or(-3)?;
    let account = args.address(1).ok_or(-3)?;
    ret::write_word(&compute_grant_role_hash(&role_id, &account));
    Ok(())
}

fn handle_hash_revoke_role(args: &CalldataReader) -> Result<(), i32> {
    let role_id = args.bytes32(0).ok_or(-3)?;
    let account = args.address(1).ok_or(-3)?;
    ret::write_word(&compute_revoke_role_hash(&role_id, &account));
    Ok(())
}

fn handle_hash_register_share_class(args: &CalldataReader) -> Result<(), i32> {
    let share_ledger = args.address(0).ok_or(-3)?;
    let votes_per_share = args.u64(1).ok_or(-3)?;
    let conversion_numer = args.u64(2).ok_or(-3)?;
    let conversion_denom = args.u64(3).ok_or(-3)?;
    ret::write_word(&compute_register_share_class_hash(
        &share_ledger,
        votes_per_share,
        conversion_numer,
        conversion_denom,
    ));
    Ok(())
}

// ============================================================================
// Epoch-Versioned `CompanyAuditKey`, Scoped Auditor Grants & `IAS 24` Insiders
// ============================================================================

fn audit_pk_key(epoch: u64) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"chr:aud:pk:").push_u64_be(epoch)
}

fn audit_wrap_key(epoch: u64, officer: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"chr:aud:wr:")
        .push_u64_be(epoch)
        .push(officer)
}

fn audit_grant_key(idx: u64) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"chr:aud:gr:").push_u64_be(idx)
}

fn is_audit_authorized_officer(registry: &[u8; 20], candidate: &[u8; 20]) -> bool {
    if *candidate == [0u8; 20] {
        return false;
    }
    has_active_role(registry, &ROLE_DIRECTOR, candidate)
        || has_active_role(registry, &ROLE_TREASURY_MANAGER, candidate)
        || has_active_role(registry, &ROLE_CHIEF_ACCOUNTANT, candidate)
}

fn resolve_charter_board_or_fn_policy(sel: &[u8; 4]) -> Result<[u8; 32], i32> {
    if let Ok(pol) = require_charter_function_auth(sel) {
        return Ok(pol);
    }
    let mut buf = [0u8; MAX_ENCODED_POLICY_BYTES];
    if resolve_policy_into(&context::self_address(), &POLICY_BOARD_RESOLUTION, &mut buf).is_some()
        || resolve_policy_into(&[0u8; 20], &POLICY_BOARD_RESOLUTION, &mut buf).is_some()
    {
        return Ok(POLICY_BOARD_RESOLUTION);
    }
    Err(ERR_FUNCTION_AUTH_NOT_SET)
}

fn compute_rotate_audit_epoch_hash(new_audit_pk: &[u8; 32], wraps_blob: &[u8]) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &ACTION_ROTATE_AUDIT_KEY)
        .push_bytes32(new_audit_pk)
        .push_bytes32(&hps_sdk::crypto::keccak256_host(wraps_blob))
        .finish()
}

fn compute_grant_auditor_key_hash(
    epoch: u64,
    category_id: &[u8; 32],
    period_tag: &[u8; 32],
    auditor_id: &[u8; 20],
    envelope: &[u8],
) -> [u8; 32] {
    ActionHasher::<224>::new(&context::self_address(), &ACTION_GRANT_AUDITOR_KEY)
        .push_u64(epoch)
        .push_bytes32(category_id)
        .push_bytes32(period_tag)
        .push_address(auditor_id)
        .push_bytes32(&hps_sdk::crypto::keccak256_host(envelope))
        .finish()
}

/// `wraps_blob` layout: `[count: u16 BE]([officerIdentity: 20][envLen: u16 BE][wrappedBytes])*`
fn handle_init_or_rotate_audit_epoch(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-57);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-57)?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let new_audit_pk = args.bytes32(0).ok_or(-3)?;
    let wraps_blob = args.dynamic_bytes(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    if new_audit_pk == [0u8; 32] || new_audit_pk == IDENTITY_POINT_BYTES || wraps_blob.len() < 2 {
        return Err(-59);
    }

    let cur_epoch = storage::get_u64(KEY_AUDIT_EPOCH);
    if cur_epoch == 0 && auth_obj == [0u8; 20] {
        // Initial Epoch 1 bootstrap allowed by Charter initializer or any active Director/CFO/Chief Accountant!
        let init_by = storage::get_address(KEY_INITIALIZER).unwrap_or([0u8; 20]);
        if caller != init_by && !is_audit_authorized_officer(&registry, &caller) {
            return Err(-65);
        }
    } else {
        if storage::get_u64(KEY_STATE) != CHARTER_STATE_ACTIVE {
            return Err(ERR_CHARTER_NOT_ACTIVE);
        }
        let req_pol = resolve_charter_board_or_fn_policy(&SEL_ROTATE_AUDIT_EPOCH)?;
        let ah = compute_rotate_audit_epoch_hash(&new_audit_pk, wraps_blob);
        let me = context::self_address();
        verify_and_consume_auth(&registry, &auth_obj, &me, &req_pol, &ah, &caller)?;
    }

    let count = u16::from_be_bytes([wraps_blob[0], wraps_blob[1]]) as usize;
    if count == 0 || count > MAX_MEMBERS_PER_STAGE {
        return Err(-59);
    }

    let next_epoch = cur_epoch + 1;
    let mut pos = 2usize;
    let mut i = 0usize;
    while i < count {
        if pos + 22 > wraps_blob.len() {
            return Err(-3);
        }
        let mut officer = [0u8; 20];
        officer.copy_from_slice(&wraps_blob[pos..pos + 20]);
        let elen = u16::from_be_bytes([wraps_blob[pos + 20], wraps_blob[pos + 21]]) as usize;
        pos += 22;
        if elen == 0 || elen > MAX_AUDIT_ENVELOPE_BYTES || pos + elen > wraps_blob.len() {
            return Err(-59);
        }
        if !is_audit_authorized_officer(&registry, &officer) {
            let init_by = storage::get_address(KEY_INITIALIZER).unwrap_or([0u8; 20]);
            if !(cur_epoch == 0 && officer == init_by) {
                return Err(-65);
            }
        }
        let wk = audit_wrap_key(next_epoch, &officer);
        storage::set(wk.as_slice(), &wraps_blob[pos..pos + elen]);
        pos += elen;
        i += 1;
    }

    let pk_k = audit_pk_key(next_epoch);
    storage::set(pk_k.as_slice(), &new_audit_pk);
    storage::set_u64(KEY_AUDIT_EPOCH, next_epoch);

    events::emit(
        &[
            AUDIT_EPOCH_ROTATED,
            new_audit_pk,
            addr_topic(&caller),
        ],
        &next_epoch.to_be_bytes(),
    );
    ret::write_u64_word(next_epoch);
    Ok(())
}

fn handle_wrap_audit_key_for_officer(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    if !is_audit_authorized_officer(&registry, &caller) {
        return Err(-65);
    }
    let epoch = args.u64(0).ok_or(-3)?;
    let target_officer = args.address(1).ok_or(-3)?;
    let env = args.dynamic_bytes(2).ok_or(-3)?;

    let cur_epoch = storage::get_u64(KEY_AUDIT_EPOCH);
    if epoch == 0
        || epoch > cur_epoch
        || env.is_empty()
        || env.len() > MAX_AUDIT_ENVELOPE_BYTES
        || !is_audit_authorized_officer(&registry, &target_officer)
    {
        return Err(-59);
    }
    let wk = audit_wrap_key(epoch, &target_officer);
    storage::set(wk.as_slice(), env);
    events::emit(
        &[
            AUDIT_OFFICER_WRAPPED,
            addr_topic(&target_officer),
            addr_topic(&caller),
        ],
        &epoch.to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

const FIXED_AUD_GRANT_HDR: usize = 101; // [epoch:8][cat:32][period:32][auditor:20][blk:8][revoked:1]

fn handle_grant_auditor_category_key(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let epoch = args.u64(0).ok_or(-3)?;
    let category_id = args.bytes32(1).ok_or(-3)?;
    let period_tag = args.bytes32(2).ok_or(-3)?;
    let auditor_id = args.address(3).ok_or(-3)?;
    let env = args.dynamic_bytes(4).ok_or(-3)?;
    let auth_obj = args.address(5).ok_or(-3)?;

    let cur_epoch = storage::get_u64(KEY_AUDIT_EPOCH);
    if epoch == 0
        || epoch > cur_epoch
        || category_id == [0u8; 32]
        || env.is_empty()
        || env.len() > MAX_AUDIT_ENVELOPE_BYTES
    {
        return Err(-59);
    }
    require_valid_identity(&registry, &auditor_id)?;

    let req_pol = resolve_charter_board_or_fn_policy(&SEL_GRANT_AUDITOR_KEY)?;
    let ah = compute_grant_auditor_key_hash(epoch, &category_id, &period_tag, &auditor_id, env);
    let me = context::self_address();
    verify_and_consume_auth(&registry, &auth_obj, &me, &req_pol, &ah, &caller)?;

    let idx = storage::get_u64(KEY_AUD_GRANT_CNT);
    let mut rec = [0u8; FIXED_AUD_GRANT_HDR + 2 + MAX_AUDIT_ENVELOPE_BYTES];
    rec[0..8].copy_from_slice(&epoch.to_be_bytes());
    rec[8..40].copy_from_slice(&category_id);
    rec[40..72].copy_from_slice(&period_tag);
    rec[72..92].copy_from_slice(&auditor_id);
    rec[92..100].copy_from_slice(&context::block_number().to_be_bytes());
    rec[100] = 0; // active
    rec[101..103].copy_from_slice(&(env.len() as u16).to_be_bytes());
    rec[103..103 + env.len()].copy_from_slice(env);

    let gk = audit_grant_key(idx);
    storage::set(gk.as_slice(), &rec[..103 + env.len()]);
    storage::set_u64(KEY_AUD_GRANT_CNT, idx + 1);

    events::emit(
        &[
            AUDITOR_KEY_GRANTED,
            category_id,
            addr_topic(&auditor_id),
            period_tag,
        ],
        &epoch.to_be_bytes(),
    );
    ret::write_u64_word(idx);
    Ok(())
}

fn handle_revoke_auditor_category_key(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_and_valid_caller()?;
    let idx = args.u64(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if idx >= storage::get_u64(KEY_AUD_GRANT_CNT) {
        return Err(-62);
    }
    let gk = audit_grant_key(idx);
    let mut rec = [0u8; FIXED_AUD_GRANT_HDR + 2 + MAX_AUDIT_ENVELOPE_BYTES];
    let n = storage::get_into(gk.as_slice(), &mut rec).ok_or(-62)?;
    if n < FIXED_AUD_GRANT_HDR + 2 {
        return Err(-62);
    }
    let req_pol = resolve_charter_board_or_fn_policy(&SEL_GRANT_AUDITOR_KEY)?;
    let ah = ActionHasher::<96>::new(&context::self_address(), &ACTION_GRANT_AUDITOR_KEY)
        .push_u64(idx)
        .push_u64(1)
        .finish();
    let me = context::self_address();
    verify_and_consume_auth(&registry, &auth_obj, &me, &req_pol, &ah, &caller)?;

    rec[100] = 1; // revoked
    rec[101..103].copy_from_slice(&0u16.to_be_bytes());
    storage::set(gk.as_slice(), &rec[..103]);
    ret::write_bool(true);
    Ok(())
}

fn handle_get_audit_epoch_state(_args: &CalldataReader) -> Result<(), i32> {
    let ep = storage::get_u64(KEY_AUDIT_EPOCH);
    let gcnt = storage::get_u64(KEY_AUD_GRANT_CNT);
    let mut out = [0u8; 48];
    out[0..8].copy_from_slice(&ep.to_be_bytes());
    if ep > 0 {
        let pk_k = audit_pk_key(ep);
        if let Some(pk) = storage::get_bytes32(pk_k.as_slice()) {
            out[8..40].copy_from_slice(&pk);
        }
    }
    out[40..48].copy_from_slice(&gcnt.to_be_bytes());
    ret::write(&out);
    Ok(())
}

fn handle_get_audit_pubkey(args: &CalldataReader) -> Result<(), i32> {
    let ep = args.u64(0).ok_or(-3)?;
    let pk = if ep > 0 {
        let pk_k = audit_pk_key(ep);
        storage::get_bytes32(pk_k.as_slice()).unwrap_or([0u8; 32])
    } else {
        [0u8; 32]
    };
    ret::write(&pk);
    Ok(())
}

fn handle_get_officer_audit_envelope(args: &CalldataReader) -> Result<(), i32> {
    let ep = args.u64(0).ok_or(-3)?;
    let officer = args.address(1).ok_or(-3)?;
    let wk = audit_wrap_key(ep, &officer);
    let mut buf = [0u8; MAX_AUDIT_ENVELOPE_BYTES];
    let n = storage::get_into(wk.as_slice(), &mut buf).unwrap_or(0);
    ret::write(&buf[..n]);
    Ok(())
}

fn handle_get_auditor_grants_slice(args: &CalldataReader) -> Result<(), i32> {
    let offset = args.u64(0).ok_or(-3)?;
    let limit = args.u64(1).ok_or(-3)?.min(20);
    let total = storage::get_u64(KEY_AUD_GRANT_CNT);
    let end = offset.saturating_add(limit).min(total);

    const CAP: usize = 16 + 20 * (10 + FIXED_AUD_GRANT_HDR + 2 + MAX_AUDIT_ENVELOPE_BYTES);
    let mut out = [0u8; CAP];
    out[0..8].copy_from_slice(&total.to_be_bytes());
    let mut pos = 16usize;
    let mut returned = 0u64;
    let mut cur = offset;
    while cur < end {
        let gk = audit_grant_key(cur);
        let mut rec = [0u8; FIXED_AUD_GRANT_HDR + 2 + MAX_AUDIT_ENVELOPE_BYTES];
        if let Some(n) = storage::get_into(gk.as_slice(), &mut rec) {
            if n >= FIXED_AUD_GRANT_HDR + 2 && pos + 10 + n <= CAP {
                out[pos..pos + 8].copy_from_slice(&cur.to_be_bytes());
                out[pos + 8..pos + 10].copy_from_slice(&(n as u16).to_be_bytes());
                out[pos + 10..pos + 10 + n].copy_from_slice(&rec[..n]);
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

fn push_unique_insider(
    list: &mut [[u8; 20]; MAX_IAS24_INSIDERS],
    count: &mut usize,
    addr: &[u8; 20],
) {
    if *addr == [0u8; 20] || *count >= MAX_IAS24_INSIDERS {
        return;
    }
    let mut i = 0usize;
    while i < *count {
        if list[i] == *addr {
            return;
        }
        i += 1;
    }
    list[*count] = *addr;
    *count += 1;
}

/// Enumerates all unique `IAS 24` Related-Party Insiders of this `CorporateCharter`
/// (`treasuryAccount`, active `Directors`, `CEO`/`COO`/`CTO`/`TREASURY_MANAGER`/`CHIEF_ACCOUNTANT`/`PRODUCT_MANAGER`,
/// and significant shareholders holding `>= 5%` of total converted common shares) together with their
/// registered `Identity.ed25519PubKey()` (`[count: u16 BE]([addr: 20][edPub32: 32])*`).
fn handle_get_ias24_insider_ed_pubkeys(_args: &CalldataReader) -> Result<(), i32> {
    let mut insiders = [[0u8; 20]; MAX_IAS24_INSIDERS];
    let mut count = 0usize;

    if let Some(treas) = storage::get_address(KEY_TREASURY) {
        push_unique_insider(&mut insiders, &mut count, &treas);
    }
    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let d_cnt = load_directors(&mut dirs);
    let mut d = 0usize;
    while d < d_cnt {
        push_unique_insider(&mut insiders, &mut count, &dirs[d]);
        d += 1;
    }

    let kmp_roles = [
        ROLE_CEO,
        ROLE_COO,
        ROLE_CTO,
        ROLE_TREASURY_MANAGER,
        ROLE_CHIEF_ACCOUNTANT,
        ROLE_PRODUCT_MANAGER,
    ];
    let mut r = 0usize;
    while r < kmp_roles.len() {
        let mut mems = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
        let m_cnt = load_role_members(&kmp_roles[r], &mut mems);
        let mut m = 0usize;
        while m < m_cnt {
            push_unique_insider(&mut insiders, &mut count, &mems[m]);
            m += 1;
        }
        r += 1;
    }

    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    let sc_cnt = load_share_classes(&mut classes);
    let mut c = 0usize;
    while c < sc_cnt {
        let led = &classes[c].ledger;
        let hc_cd = CallEncoder::<16>::new(const { selector("registeredHolderCount()") });
        let h_cnt = call::static_call_u64(led, hc_cd.as_slice()).unwrap_or(0).min(64);
        let mut h = 0u64;
        while h < h_cnt {
            let ha_cd =
                CallEncoder::<64>::new(const { selector("registeredHolderAt(uint64)") }).push_u64(h);
            if let Ok(raw) = call::static_call_raw(led, ha_cd.as_slice()) {
                if raw.len() >= 32 {
                    let mut holder = [0u8; 20];
                    holder.copy_from_slice(&raw[12..32]);
                    let (h_com, tot_com) = compute_converted_common_totals(&holder);
                    if tot_com > 0 && (h_com as u128) * 20 >= (tot_com as u128) {
                        push_unique_insider(&mut insiders, &mut count, &holder);
                    }
                }
            }
            h += 1;
        }
        c += 1;
    }

    let mut out = [0u8; 2 + MAX_IAS24_INSIDERS * 52];
    out[0..2].copy_from_slice(&(count as u16).to_be_bytes());
    let ed_cd = CallEncoder::<16>::new(const { selector("ed25519PubKey()") });
    let mut idx = 0usize;
    while idx < count {
        let off = 2 + idx * 52;
        out[off..off + 20].copy_from_slice(&insiders[idx]);
        if let Ok(raw) = call::static_call_raw(&insiders[idx], ed_cd.as_slice()) {
            if raw.len() == 32 {
                out[off + 20..off + 52].copy_from_slice(raw);
            }
        }
        idx += 1;
    }
    ret::write(&out[..2 + count * 52]);
    Ok(())
}

fn handle_hash_rotate_audit_epoch(args: &CalldataReader) -> Result<(), i32> {
    let pk = args.bytes32(0).ok_or(-3)?;
    let wraps = args.dynamic_bytes(1).ok_or(-3)?;
    ret::write_word(&compute_rotate_audit_epoch_hash(&pk, wraps));
    Ok(())
}

fn handle_hash_grant_auditor_category_key(args: &CalldataReader) -> Result<(), i32> {
    let ep = args.u64(0).ok_or(-3)?;
    let cat = args.bytes32(1).ok_or(-3)?;
    let per = args.bytes32(2).ok_or(-3)?;
    let aud = args.address(3).ok_or(-3)?;
    let env = args.dynamic_bytes(4).ok_or(-3)?;
    ret::write_word(&compute_grant_auditor_key_hash(ep, &cat, &per, &aud, env));
    Ok(())
}

// ============================================================================
// Entity Profile, Cast-in-Stone `Superlexicon Pte. Ltd.` Guard, Automatic
// Company Social Group (`All Members`), & Director-Managed Social Sub-Groups
// ============================================================================

const SOCIAL_VIEW_CAP: usize = 24_576;
static mut SOCIAL_VIEW_SCRATCH: [u8; SOCIAL_VIEW_CAP] = [0u8; SOCIAL_VIEW_CAP];

fn subgroup_idx_key(slug: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"chr:sgrp:idx:").push(slug)
}

fn subgroup_rec_key(idx: usize) -> KeyBuilder<32> {
    KeyBuilder::<32>::new()
        .push(b"chr:sgrp:rec:")
        .push_u64_be(idx as u64)
}

fn subgroup_member_key(slug: &[u8; 32], member: &[u8; 20]) -> KeyBuilder<68> {
    KeyBuilder::<68>::new()
        .push(b"chr:sgrp:mem:")
        .push(slug)
        .push(member)
}

fn company_notified_key(member: &[u8; 20]) -> KeyBuilder<40> {
    KeyBuilder::<40>::new().push(b"chr:sgrp:notf:").push(member)
}

fn channel_bound_key(chan_hash: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"chr:sgrp:cbnd:")
        .push(chan_hash)
}

#[derive(Clone, Copy)]
struct SubgroupRec {
    slug: [u8; 32],
    channel_hash: [u8; 32],
    creator_director: [u8; 20],
    created_blk: u64,
    active: u8,
    label_len: u8,
    member_count: u8,
    label: [u8; MAX_SUBGROUP_LABEL_LEN],
    members: [[u8; 20]; MAX_SUBGROUP_MEMBERS],
}

const FIXED_SUBGROUP_HDR: usize = 32 + 32 + 20 + 8 + 3; // 95B
const MAX_SUBGROUP_REC_LEN: usize =
    FIXED_SUBGROUP_HDR + MAX_SUBGROUP_LABEL_LEN + MAX_SUBGROUP_MEMBERS * 20;

impl SubgroupRec {
    fn save(&self, idx: usize) {
        let ll = (self.label_len as usize).min(MAX_SUBGROUP_LABEL_LEN);
        let mc = (self.member_count as usize).min(MAX_SUBGROUP_MEMBERS);
        let mut buf = [0u8; MAX_SUBGROUP_REC_LEN];
        buf[0..32].copy_from_slice(&self.slug);
        buf[32..64].copy_from_slice(&self.channel_hash);
        buf[64..84].copy_from_slice(&self.creator_director);
        buf[84..92].copy_from_slice(&self.created_blk.to_be_bytes());
        buf[92] = self.active;
        buf[93] = ll as u8;
        buf[94] = mc as u8;
        buf[95..95 + ll].copy_from_slice(&self.label[..ll]);
        let mut m = 0usize;
        while m < mc {
            let off = 95 + ll + m * 20;
            buf[off..off + 20].copy_from_slice(&self.members[m]);
            m += 1;
        }
        let total = 95 + ll + mc * 20;
        storage::set(subgroup_rec_key(idx).as_slice(), &buf[..total]);
    }

    fn load(idx: usize) -> Option<Self> {
        let mut buf = [0u8; MAX_SUBGROUP_REC_LEN];
        let n = storage::get_into(subgroup_rec_key(idx).as_slice(), &mut buf)?;
        if n < FIXED_SUBGROUP_HDR {
            return None;
        }
        let mut slug = [0u8; 32];
        slug.copy_from_slice(&buf[0..32]);
        let mut channel_hash = [0u8; 32];
        channel_hash.copy_from_slice(&buf[32..64]);
        let mut creator_director = [0u8; 20];
        creator_director.copy_from_slice(&buf[64..84]);
        let created_blk = u64::from_be_bytes(buf[84..92].try_into().ok()?);
        let active = buf[92];
        let ll = (buf[93] as usize).min(MAX_SUBGROUP_LABEL_LEN);
        let mc = (buf[94] as usize).min(MAX_SUBGROUP_MEMBERS);
        if 95 + ll + mc * 20 > n {
            return None;
        }
        let mut label = [0u8; MAX_SUBGROUP_LABEL_LEN];
        label[..ll].copy_from_slice(&buf[95..95 + ll]);
        let mut members = [[0u8; 20]; MAX_SUBGROUP_MEMBERS];
        let mut m = 0usize;
        while m < mc {
            let off = 95 + ll + m * 20;
            members[m].copy_from_slice(&buf[off..off + 20]);
            m += 1;
        }
        Some(Self {
            slug,
            channel_hash,
            creator_director,
            created_blk,
            active,
            label_len: ll as u8,
            member_count: mc as u8,
            label,
            members,
        })
    }
}

fn has_deployed_wasm_at(addr: &[u8; 20]) -> bool {
    if *addr == [0u8; 20] {
        return false;
    }
    match context::code_hash_of(addr) {
        Some(ch) => ch != [0u8; 32],
        None => false,
    }
}

fn load_entity_name_into(buf: &mut [u8; MAX_ENTITY_NAME_LEN]) -> usize {
    storage::get_into(KEY_ENTITY_NAME, buf)
        .unwrap_or(0)
        .min(MAX_ENTITY_NAME_LEN)
}

fn build_default_group_assoc_label(out: &mut [u8; 64], suffix: &[u8]) -> usize {
    let mut name_buf = [0u8; MAX_ENTITY_NAME_LEN];
    let nlen = load_entity_name_into(&mut name_buf);
    let prefix: &[u8] = if nlen > 0 {
        &name_buf[..nlen]
    } else {
        b"Corporate Charter"
    };
    let max_pref = 64usize.saturating_sub(suffix.len());
    let plen = prefix.len().min(max_pref);
    out[..plen].copy_from_slice(&prefix[..plen]);
    let slen = suffix.len().min(64 - plen);
    out[plen..plen + slen].copy_from_slice(&suffix[..slen]);
    plen + slen
}

fn notify_member_company_social_if_needed(member: &[u8; 20], custom_label: Option<&[u8]>) {
    if !has_deployed_wasm_at(member) {
        return;
    }
    if custom_label.is_none() {
        let nk = company_notified_key(member);
        if storage::get_u64(nk.as_slice()) == 1 {
            return;
        }
        storage::set_u64(nk.as_slice(), 1);
    }
    let mut lbl_buf = [0u8; 64];
    let lbl: &[u8] = if let Some(cl) = custom_label {
        let n = cl.len().min(64);
        &cl[..n]
    } else {
        let n = build_default_group_assoc_label(&mut lbl_buf, b" - All Members");
        &lbl_buf[..n]
    };
    let me = context::self_address();
    let cd = CallEncoder::<224>::new(const {
        selector("notifyHfsAssociation(address,bytes32,string)")
    })
    .push_address(&me)
    .push_bytes32(&HFS_TYPE_CORPORATE_SOCIAL_GROUP)
    .push_u64(96)
    .push_dynamic_bytes_tail(lbl);
    let _ = call::call_raw(member, cd.as_slice());
}

fn ensure_messaging_channel_bound(messaging_hps: &[u8; 20], chan_hash: &[u8; 32]) {
    if !has_deployed_wasm_at(messaging_hps) {
        return;
    }
    let bk = channel_bound_key(chan_hash);
    if storage::get_u64(bk.as_slice()) == 1 {
        return;
    }
    let me = context::self_address();
    let cd = CallEncoder::<96>::new(const { selector("bindChannelController(bytes32,address)") })
        .push_bytes32(chan_hash)
        .push_address(&me);
    if call::call_raw(messaging_hps, cd.as_slice()).is_ok() {
        storage::set_u64(bk.as_slice(), 1);
    }
}

fn enumerate_all_company_members(out: &mut [[u8; 20]; MAX_SUBGROUP_MEMBERS]) -> usize {
    let mut count = 0usize;
    let push_uniq =
        |list: &mut [[u8; 20]; MAX_SUBGROUP_MEMBERS], cnt: &mut usize, addr: &[u8; 20]| {
            if *addr == [0u8; 20] || *cnt >= MAX_SUBGROUP_MEMBERS {
                return;
            }
            let mut i = 0usize;
            while i < *cnt {
                if list[i] == *addr {
                    return;
                }
                i += 1;
            }
            list[*cnt] = *addr;
            *cnt += 1;
        };

    if let Some(init_by) = storage::get_address(KEY_INITIALIZER) {
        push_uniq(out, &mut count, &init_by);
    }

    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let d_cnt = load_directors(&mut dirs);
    let mut d = 0usize;
    while d < d_cnt {
        push_uniq(out, &mut count, &dirs[d]);
        d += 1;
    }

    let mut pdirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let pd_cnt = load_pending_directors(&mut pdirs);
    let mut pd = 0usize;
    while pd < pd_cnt {
        push_uniq(out, &mut count, &pdirs[pd]);
        pd += 1;
    }

    let r_cnt = storage::get_u64(KEY_DEFINED_ROLES_COUNT) as usize;
    let mut r = 0usize;
    while r < r_cnt.min(MAX_DEFINED_ROLES) {
        if let Some(rid) = storage::get_bytes32(defined_role_at_key(r as u64).as_slice()) {
            let mut r_mems = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
            let rm_cnt = load_role_members(&rid, &mut r_mems);
            let mut m = 0usize;
            while m < rm_cnt {
                push_uniq(out, &mut count, &r_mems[m]);
                m += 1;
            }
        }
        r += 1;
    }

    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    let sc_cnt = load_share_classes(&mut classes);
    let mut c = 0usize;
    while c < sc_cnt {
        let led = &classes[c].ledger;
        if has_deployed_wasm_at(led) {
            let hc_cd = CallEncoder::<16>::new(const { selector("registeredHolderCount()") });
            let h_cnt = call::static_call_u64(led, hc_cd.as_slice()).unwrap_or(0).min(64);
            let mut h = 0u64;
            while h < h_cnt {
                let ha_cd = CallEncoder::<64>::new(const {
                    selector("registeredHolderAt(uint64)")
                })
                .push_u64(h);
                if let Ok(raw) = call::static_call_raw(led, ha_cd.as_slice()) {
                    if raw.len() >= 32 {
                        let mut holder = [0u8; 20];
                        holder.copy_from_slice(&raw[12..32]);
                        let bal_cd =
                            CallEncoder::<64>::new(const { selector("balanceOf(address)") })
                                .push_address(&holder);
                        if call::static_call_u64(led, bal_cd.as_slice()).unwrap_or(0) > 0 {
                            push_uniq(out, &mut count, &holder);
                        }
                    }
                }
                h += 1;
            }
        }
        c += 1;
    }

    count
}

fn auto_provision_company_social_group() -> usize {
    storage::set_u64(KEY_ALL_GROUP_INIT, 1);
    let me = context::self_address();
    let all_chan = company_group_channel_hash(&me, &SUBGROUP_ALL_MEMBERS);
    if let Some(msg_hps) = storage::get_address(KEY_MESSAGING_HPS) {
        if msg_hps != [0u8; 20] {
            ensure_messaging_channel_bound(&msg_hps, &all_chan);
        }
    }
    let mut members = [[0u8; 20]; MAX_SUBGROUP_MEMBERS];
    let cnt = enumerate_all_company_members(&mut members);
    let mut i = 0usize;
    while i < cnt {
        notify_member_company_social_if_needed(&members[i], None);
        i += 1;
    }
    events::emit(&[COMPANY_GROUP_SYNCED, all_chan], &(cnt as u64).to_be_bytes());
    cnt
}

fn is_active_consented_director(registry: &[u8; 20], candidate: &[u8; 20]) -> bool {
    if *candidate == [0u8; 20] || !has_director_consented(candidate) {
        return false;
    }
    if require_valid_identity(registry, candidate).is_err() {
        return false;
    }
    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let count = load_directors(&mut dirs);
    let mut i = 0usize;
    while i < count {
        if &dirs[i] == candidate {
            return true;
        }
        i += 1;
    }
    false
}

fn is_company_social_member_internal(registry: &[u8; 20], account: &[u8; 20]) -> bool {
    if *account == [0u8; 20] || require_valid_identity(registry, account).is_err() {
        return false;
    }
    if let Some(init_by) = storage::get_address(KEY_INITIALIZER) {
        if init_by == *account {
            return true;
        }
    }
    let mut dirs = [[0u8; 20]; MAX_MEMBERS_PER_STAGE];
    let d_cnt = load_directors(&mut dirs);
    let mut d = 0usize;
    while d < d_cnt {
        if &dirs[d] == account {
            return true;
        }
        d += 1;
    }
    if storage::get_u64(director_pending_key(account).as_slice()) == 1 {
        return true;
    }
    let r_cnt = storage::get_u64(KEY_DEFINED_ROLES_COUNT) as usize;
    let mut r = 0usize;
    while r < r_cnt.min(MAX_DEFINED_ROLES) {
        if let Some(rid) = storage::get_bytes32(defined_role_at_key(r as u64).as_slice()) {
            if storage::get_u64(role_has_key(&rid, account).as_slice()) == 1 {
                return true;
            }
        }
        r += 1;
    }
    let (holder_common, _) = compute_converted_common_totals(account);
    if holder_common > 0 {
        return true;
    }
    let mut classes = [ShareClassSpec::empty(); MAX_SHARE_CLASSES];
    let sc_cnt = load_share_classes(&mut classes);
    let mut c = 0usize;
    while c < sc_cnt {
        let bal_cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") })
            .push_address(account);
        if call::static_call_u64(&classes[c].ledger, bal_cd.as_slice()).unwrap_or(0) > 0 {
            return true;
        }
        c += 1;
    }
    false
}

fn is_subgroup_member_internal(
    registry: &[u8; 20],
    slug: &[u8; 32],
    account: &[u8; 20],
) -> bool {
    if *slug == [0u8; 32] || *slug == SUBGROUP_ALL_MEMBERS {
        return is_company_social_member_internal(registry, account);
    }
    if *account == [0u8; 20] {
        return false;
    }
    let idx_plus_1 = storage::get_u64(subgroup_idx_key(slug).as_slice()) as usize;
    if idx_plus_1 == 0 {
        return false;
    }
    if storage::get_u64(subgroup_member_key(slug, account).as_slice()) != 1 {
        return false;
    }
    let Some(rec) = SubgroupRec::load(idx_plus_1 - 1) else {
        return false;
    };
    if rec.active != 1 {
        return false;
    }
    require_valid_identity(registry, account).is_ok()
}

fn identity_authorizes_actor(identity_hps: &[u8; 20], actor: &[u8; 20]) -> bool {
    if *identity_hps == [0u8; 20] || *actor == [0u8; 20] {
        return false;
    }
    if identity_hps == actor {
        return true;
    }
    if !has_deployed_wasm_at(identity_hps) {
        return false;
    }
    let auth_cd =
        CallEncoder::<64>::new(const { selector("isAuthorized(address)") }).push_address(actor);
    if let Ok(true) = call::static_call_bool(identity_hps, auth_cd.as_slice()) {
        return true;
    }
    let own_cd = CallEncoder::<16>::new(const { selector("owner()") });
    if let Ok(raw) = call::static_call_raw(identity_hps, own_cd.as_slice()) {
        if raw.len() >= 32 && raw[0..12] == [0u8; 12] && &raw[12..32] == actor {
            return true;
        }
    }
    false
}

fn configure_entity_and_social_internal(
    legal_name: &[u8],
    jurisdiction: &[u8],
    reg_id: &[u8],
    hfs_registry: &[u8; 20],
    messaging_hps: &[u8; 20],
) -> Result<(), i32> {
    if legal_name.is_empty()
        || legal_name.len() > MAX_ENTITY_NAME_LEN
        || jurisdiction.len() > MAX_JURISDICTION_LEN
        || reg_id.len() > MAX_REG_ID_LEN
    {
        return Err(-59);
    }

    let me = context::self_address();
    let already_sovereign = storage::get_u64(KEY_SOVEREIGN_SEALED) == 1;

    // Protocol-level anti-imposter rule:
    // Any entity name matching or confusable with `Superlexicon` MUST be the single cast-in-stone
    // `HfsRegistry.sovereignCharter()` instance (`Superlexicon Pte. Ltd.` incorporated in Singapore)!
    if is_confusable_superlexicon_name(legal_name) {
        let eff_hfs_reg = if *hfs_registry != [0u8; 20] {
            *hfs_registry
        } else {
            storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20])
        };
        let Some(sov_addr) = query_sovereign_charter(&eff_hfs_reg) else {
            return Err(ERR_RESERVED_ENTITY_NAME);
        };
        if sov_addr != me {
            return Err(ERR_RESERVED_ENTITY_NAME);
        }
        // Canonicalize Superlexicon's legal name & Singapore jurisdiction in stone
        if legal_name != b"Superlexicon Pte. Ltd."
            || (jurisdiction != b"Singapore" && jurisdiction != b"SG")
        {
            return Err(ERR_RESERVED_ENTITY_NAME);
        }
        storage::set_u64(KEY_SOVEREIGN_SEALED, 1);
    } else if already_sovereign {
        // Sovereign charter's legal name can never be changed away from `Superlexicon Pte. Ltd.`
        return Err(ERR_RESERVED_ENTITY_NAME);
    }

    if !already_sovereign {
        storage::set(KEY_ENTITY_NAME, legal_name);
        storage::set(KEY_ENTITY_JURISDICTION, jurisdiction);
    }
    if !reg_id.is_empty() {
        let mut prev_reg = [0u8; MAX_REG_ID_LEN];
        let prev_len = storage::get_into(KEY_ENTITY_REG_ID, &mut prev_reg).unwrap_or(0);
        if !already_sovereign || prev_len == 0 {
            storage::set(KEY_ENTITY_REG_ID, reg_id);
        }
    }
    if *hfs_registry != [0u8; 20] && storage::get_address(KEY_HFS_REGISTRY).is_none() {
        storage::set_address(KEY_HFS_REGISTRY, hfs_registry);
    }
    if *messaging_hps != [0u8; 20] {
        storage::set_address(KEY_MESSAGING_HPS, messaging_hps);
    }

    auto_provision_company_social_group();

    let name_hash = hps_sdk::crypto::keccak256_host(legal_name);
    let is_sov = storage::get_u64(KEY_SOVEREIGN_SEALED) == 1;
    events::emit(
        &[ENTITY_CONFIGURED, addr_topic(&me), name_hash],
        &[u8::from(is_sov)],
    );
    Ok(())
}

fn handle_initialize_entity_with_governance(args: &CalldataReader) -> Result<(), i32> {
    let registry = args.address(0).ok_or(-3)?;
    let legal_name = args.dynamic_bytes(1).ok_or(-3)?;
    let jurisdiction = args.dynamic_bytes(2).ok_or(-3)?;
    let reg_id = args.dynamic_bytes(3).ok_or(-3)?;
    let hfs_registry = args.address(4).ok_or(-3)?;
    let messaging_hps = args.address(5).ok_or(-3)?;
    let roles_blob = args.dynamic_bytes(6).ok_or(-3)?;
    let policies_blob = args.dynamic_bytes(7).ok_or(-3)?;
    let fn_auths_blob = args.dynamic_bytes(8).ok_or(-3)?;
    let share_classes_blob = args.dynamic_bytes(9).ok_or(-3)?;
    let modules_blob = args.dynamic_bytes(10).ok_or(-3)?;

    execute_initialize_with_governance(
        &registry,
        roles_blob,
        policies_blob,
        fn_auths_blob,
        share_classes_blob,
        modules_blob,
    )?;
    configure_entity_and_social_internal(
        legal_name,
        jurisdiction,
        reg_id,
        &hfs_registry,
        &messaging_hps,
    )?;
    ret::write_bool(true);
    Ok(())
}

fn handle_configure_entity_and_social(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_any_state_caller()?;
    let init_by = storage::get_address(KEY_INITIALIZER).unwrap_or([0u8; 20]);
    if caller != init_by && !is_active_consented_director(&registry, &caller) {
        return Err(ERR_NOT_ACTIVE_DIRECTOR);
    }
    // If entity name was already set on a non-sovereign charter, only allow updating unset messaging/regId
    let mut existing_name = [0u8; MAX_ENTITY_NAME_LEN];
    let existing_len = load_entity_name_into(&mut existing_name);
    let legal_name = args.dynamic_bytes(0).ok_or(-3)?;
    let jurisdiction = args.dynamic_bytes(1).ok_or(-3)?;
    let reg_id = args.dynamic_bytes(2).ok_or(-3)?;
    let hfs_registry = args.address(3).ok_or(-3)?;
    let messaging_hps = args.address(4).ok_or(-3)?;

    if existing_len > 0 && legal_name != &existing_name[..existing_len] {
        return Err(-61);
    }

    configure_entity_and_social_internal(
        legal_name,
        jurisdiction,
        reg_id,
        &hfs_registry,
        &messaging_hps,
    )?;
    ret::write_bool(true);
    Ok(())
}

/// Allows an active consented Director to stamp the official corporate registry number (e.g.
/// Singapore ACRA UEN) once issued, locking it on-chain when sovereign-sealed.
fn handle_set_registration_id(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_any_state_caller()?;
    if !is_active_consented_director(&registry, &caller) {
        return Err(ERR_NOT_ACTIVE_DIRECTOR);
    }
    let reg_id = args.dynamic_bytes(0).ok_or(-3)?;
    if reg_id.is_empty() || reg_id.len() > MAX_REG_ID_LEN {
        return Err(-59);
    }
    let mut prev = [0u8; MAX_REG_ID_LEN];
    let prev_len = storage::get_into(KEY_ENTITY_REG_ID, &mut prev).unwrap_or(0);
    if storage::get_u64(KEY_SOVEREIGN_SEALED) == 1 && prev_len > 0 {
        return Err(-61);
    }
    storage::set(KEY_ENTITY_REG_ID, reg_id);
    ret::write_bool(true);
    Ok(())
}

fn handle_entity_profile(_args: &CalldataReader) -> Result<(), i32> {
    let mut name_buf = [0u8; MAX_ENTITY_NAME_LEN];
    let nlen = load_entity_name_into(&mut name_buf);
    let mut jur_buf = [0u8; MAX_JURISDICTION_LEN];
    let jlen = storage::get_into(KEY_ENTITY_JURISDICTION, &mut jur_buf)
        .unwrap_or(0)
        .min(MAX_JURISDICTION_LEN);
    let mut reg_buf = [0u8; MAX_REG_ID_LEN];
    let rlen = storage::get_into(KEY_ENTITY_REG_ID, &mut reg_buf)
        .unwrap_or(0)
        .min(MAX_REG_ID_LEN);

    let msg_hps = storage::get_address(KEY_MESSAGING_HPS).unwrap_or([0u8; 20]);
    let hfs_reg = storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]);
    let all_chan = company_group_channel_hash(&context::self_address(), &SUBGROUP_ALL_MEMBERS);
    let sgrp_cnt = storage::get_u64(KEY_SUBGROUP_CNT) as u16;

    let mut out = [0u8; 81 + MAX_ENTITY_NAME_LEN + MAX_JURISDICTION_LEN + MAX_REG_ID_LEN];
    out[0] = u8::from(storage::get_u64(KEY_SOVEREIGN_SEALED) == 1);
    out[1..3].copy_from_slice(&(nlen as u16).to_be_bytes());
    out[3..5].copy_from_slice(&(jlen as u16).to_be_bytes());
    out[5..7].copy_from_slice(&(rlen as u16).to_be_bytes());
    out[7..27].copy_from_slice(&msg_hps);
    out[27..47].copy_from_slice(&hfs_reg);
    out[47..79].copy_from_slice(&all_chan);
    out[79..81].copy_from_slice(&sgrp_cnt.to_be_bytes());

    let mut pos = 81usize;
    out[pos..pos + nlen].copy_from_slice(&name_buf[..nlen]);
    pos += nlen;
    out[pos..pos + jlen].copy_from_slice(&jur_buf[..jlen]);
    pos += jlen;
    out[pos..pos + rlen].copy_from_slice(&reg_buf[..rlen]);
    pos += rlen;

    ret::write(&out[..pos]);
    Ok(())
}

fn handle_is_sovereign_superlexicon(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_bool(storage::get_u64(KEY_SOVEREIGN_SEALED) == 1);
    Ok(())
}

fn handle_messaging_hps(_args: &CalldataReader) -> Result<(), i32> {
    let addr = storage::get_address(KEY_MESSAGING_HPS).unwrap_or([0u8; 20]);
    ret::write_address(&addr);
    Ok(())
}

fn handle_company_group_channel_hash(args: &CalldataReader) -> Result<(), i32> {
    let slug = args.bytes32(0).ok_or(-3)?;
    let ch = company_group_channel_hash(&context::self_address(), &slug);
    ret::write_word(&ch);
    Ok(())
}

fn handle_sync_company_social_group(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-57);
    }
    let cnt = auto_provision_company_social_group();
    ret::write_u64_word(cnt as u64);
    Ok(())
}

fn handle_is_company_social_member(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        ret::write_bool(false);
        return Ok(());
    }
    let Some(registry) = storage::get_address(KEY_REGISTRY) else {
        ret::write_bool(false);
        return Ok(());
    };
    let account = args.address(0).ok_or(-3)?;
    ret::write_bool(is_company_social_member_internal(&registry, &account));
    Ok(())
}

/// Any single active consented Director of this `CorporateCharter` can create a company-linked
/// social subgroup (e.g. `keccak256("developers")` -> `"Superlexicon · Developers"`).
fn handle_create_company_subgroup(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_any_state_caller()?;
    if !is_active_consented_director(&registry, &caller) {
        return Err(ERR_NOT_ACTIVE_DIRECTOR);
    }
    let slug = args.bytes32(0).ok_or(-3)?;
    let label = args.dynamic_bytes(1).ok_or(-3)?;
    let members_packed = args.dynamic_bytes(2).ok_or(-3)?;

    if slug == [0u8; 32]
        || slug == SUBGROUP_ALL_MEMBERS
        || label.is_empty()
        || label.len() > MAX_SUBGROUP_LABEL_LEN
        || members_packed.len() % 20 != 0
    {
        return Err(-59);
    }

    // Non-sovereign charters cannot name a subgroup after `Superlexicon`!
    if storage::get_u64(KEY_SOVEREIGN_SEALED) != 1 && is_confusable_superlexicon_name(label) {
        return Err(ERR_RESERVED_ENTITY_NAME);
    }

    if storage::get_u64(subgroup_idx_key(&slug).as_slice()) != 0 {
        return Err(ERR_SUBGROUP_ALREADY_EXISTS);
    }

    let cur_cnt = storage::get_u64(KEY_SUBGROUP_CNT) as usize;
    if cur_cnt >= MAX_COMPANY_SUBGROUPS {
        return Err(-61);
    }

    let me = context::self_address();
    let chan_hash = company_group_channel_hash(&me, &slug);

    let mut members = [[0u8; 20]; MAX_SUBGROUP_MEMBERS];
    members[0] = caller;
    let mut mc = 1usize;

    let packed_cnt = members_packed.len() / 20;
    let mut i = 0usize;
    while i < packed_cnt {
        if mc >= MAX_SUBGROUP_MEMBERS {
            return Err(-61);
        }
        let mut cand = [0u8; 20];
        cand.copy_from_slice(&members_packed[i * 20..(i + 1) * 20]);
        if cand == [0u8; 20] {
            return Err(-59);
        }
        let mut dup = false;
        let mut k = 0usize;
        while k < mc {
            if members[k] == cand {
                dup = true;
                break;
            }
            k += 1;
        }
        if !dup {
            require_valid_identity(&registry, &cand)?;
            members[mc] = cand;
            mc += 1;
        }
        i += 1;
    }

    let mut lbl_arr = [0u8; MAX_SUBGROUP_LABEL_LEN];
    lbl_arr[..label.len()].copy_from_slice(label);

    let rec = SubgroupRec {
        slug,
        channel_hash: chan_hash,
        creator_director: caller,
        created_blk: context::block_number(),
        active: 1,
        label_len: label.len() as u8,
        member_count: mc as u8,
        label: lbl_arr,
        members,
    };
    rec.save(cur_cnt);
    storage::set_u64(subgroup_idx_key(&slug).as_slice(), (cur_cnt + 1) as u64);
    storage::set_u64(KEY_SUBGROUP_CNT, (cur_cnt + 1) as u64);

    if let Some(msg_hps) = storage::get_address(KEY_MESSAGING_HPS) {
        if msg_hps != [0u8; 20] {
            ensure_messaging_channel_bound(&msg_hps, &chan_hash);
        }
    }

    let mut m = 0usize;
    while m < mc {
        storage::set_u64(subgroup_member_key(&slug, &members[m]).as_slice(), 1);
        notify_member_company_social_if_needed(&members[m], Some(label));
        m += 1;
    }

    events::emit(
        &[COMPANY_SUBGROUP_CREATED, slug, chan_hash, addr_topic(&caller)],
        &(mc as u64).to_be_bytes(),
    );
    ret::write_word(&chan_hash);
    Ok(())
}

fn handle_add_subgroup_member(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_any_state_caller()?;
    if !is_active_consented_director(&registry, &caller) {
        return Err(ERR_NOT_ACTIVE_DIRECTOR);
    }
    let slug = args.bytes32(0).ok_or(-3)?;
    let member = args.address(1).ok_or(-3)?;
    if slug == [0u8; 32] || slug == SUBGROUP_ALL_MEMBERS || member == [0u8; 20] {
        return Err(-59);
    }
    require_valid_identity(&registry, &member)?;

    let idx_plus_1 = storage::get_u64(subgroup_idx_key(&slug).as_slice()) as usize;
    if idx_plus_1 == 0 {
        return Err(ERR_SUBGROUP_NOT_FOUND);
    }
    let idx = idx_plus_1 - 1;
    let mut rec = SubgroupRec::load(idx).ok_or(ERR_SUBGROUP_NOT_FOUND)?;
    if rec.active != 1 {
        return Err(ERR_SUBGROUP_NOT_FOUND);
    }

    let mc = rec.member_count as usize;
    let mut i = 0usize;
    while i < mc {
        if rec.members[i] == member {
            storage::set_u64(subgroup_member_key(&slug, &member).as_slice(), 1);
            ret::write_u64_word(mc as u64);
            return Ok(());
        }
        i += 1;
    }
    if mc >= MAX_SUBGROUP_MEMBERS {
        return Err(-61);
    }
    rec.members[mc] = member;
    rec.member_count = (mc + 1) as u8;
    rec.save(idx);
    storage::set_u64(subgroup_member_key(&slug, &member).as_slice(), 1);

    let ll = rec.label_len as usize;
    notify_member_company_social_if_needed(&member, Some(&rec.label[..ll]));

    events::emit(
        &[
            COMPANY_SUBGROUP_MEMBER_ADDED,
            slug,
            addr_topic(&member),
            addr_topic(&caller),
        ],
        &((mc + 1) as u64).to_be_bytes(),
    );
    ret::write_u64_word((mc + 1) as u64);
    Ok(())
}

fn handle_remove_subgroup_member(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_any_state_caller()?;
    if !is_active_consented_director(&registry, &caller) {
        return Err(ERR_NOT_ACTIVE_DIRECTOR);
    }
    let slug = args.bytes32(0).ok_or(-3)?;
    let member = args.address(1).ok_or(-3)?;
    let idx_plus_1 = storage::get_u64(subgroup_idx_key(&slug).as_slice()) as usize;
    if idx_plus_1 == 0 {
        return Err(ERR_SUBGROUP_NOT_FOUND);
    }
    let idx = idx_plus_1 - 1;
    let mut rec = SubgroupRec::load(idx).ok_or(ERR_SUBGROUP_NOT_FOUND)?;

    let mc = rec.member_count as usize;
    let mut found: Option<usize> = None;
    let mut i = 0usize;
    while i < mc {
        if rec.members[i] == member {
            found = Some(i);
            break;
        }
        i += 1;
    }
    let Some(rm_idx) = found else {
        return Err(-62);
    };

    let mut j = rm_idx;
    while j + 1 < mc {
        rec.members[j] = rec.members[j + 1];
        j += 1;
    }
    rec.members[mc - 1] = [0u8; 20];
    rec.member_count = (mc - 1) as u8;
    rec.save(idx);
    storage::set_u64(subgroup_member_key(&slug, &member).as_slice(), 0);

    events::emit(
        &[
            COMPANY_SUBGROUP_MEMBER_REMOVED,
            slug,
            addr_topic(&member),
            addr_topic(&caller),
        ],
        &((mc - 1) as u64).to_be_bytes(),
    );
    ret::write_u64_word((mc - 1) as u64);
    Ok(())
}

fn handle_is_subgroup_member(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        ret::write_bool(false);
        return Ok(());
    }
    let Some(registry) = storage::get_address(KEY_REGISTRY) else {
        ret::write_bool(false);
        return Ok(());
    };
    let slug = args.bytes32(0).ok_or(-3)?;
    let account = args.address(1).ok_or(-3)?;
    ret::write_bool(is_subgroup_member_internal(&registry, &slug, &account));
    Ok(())
}

/// Checks whether `actor_or_eoa` is EITHER a direct `Identity` HFS member of `subgroupSlug` OR an
/// authorized owner / device / delegate EOA of an `Identity` HFS member of `subgroupSlug`.
/// Used by both `AppStore` and `lexicon`'s Web JSON-RPC deployment gateway!
fn handle_is_subgroup_authorized_actor(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        ret::write_bool(false);
        return Ok(());
    }
    let Some(registry) = storage::get_address(KEY_REGISTRY) else {
        ret::write_bool(false);
        return Ok(());
    };
    let slug = args.bytes32(0).ok_or(-3)?;
    let actor = args.address(1).ok_or(-3)?;
    if actor == [0u8; 20] {
        ret::write_bool(false);
        return Ok(());
    }
    if is_subgroup_member_internal(&registry, &slug, &actor) {
        ret::write_bool(true);
        return Ok(());
    }

    if slug == [0u8; 32] || slug == SUBGROUP_ALL_MEMBERS {
        let mut all_mems = [[0u8; 20]; MAX_SUBGROUP_MEMBERS];
        let cnt = enumerate_all_company_members(&mut all_mems);
        let mut i = 0usize;
        while i < cnt {
            if identity_authorizes_actor(&all_mems[i], &actor) {
                ret::write_bool(true);
                return Ok(());
            }
            i += 1;
        }
        ret::write_bool(false);
        return Ok(());
    }

    let idx_plus_1 = storage::get_u64(subgroup_idx_key(&slug).as_slice()) as usize;
    if idx_plus_1 == 0 {
        ret::write_bool(false);
        return Ok(());
    }
    let Some(rec) = SubgroupRec::load(idx_plus_1 - 1) else {
        ret::write_bool(false);
        return Ok(());
    };
    if rec.active != 1 {
        ret::write_bool(false);
        return Ok(());
    }
    let mc = rec.member_count as usize;
    let mut i = 0usize;
    while i < mc {
        let m = &rec.members[i];
        if require_valid_identity(&registry, m).is_ok() && identity_authorizes_actor(m, &actor) {
            ret::write_bool(true);
            return Ok(());
        }
        i += 1;
    }
    ret::write_bool(false);
    Ok(())
}

fn handle_post_company_group_message(args: &CalldataReader) -> Result<(), i32> {
    let (registry, caller) = ensure_initialized_any_state_caller()?;
    let slug = args.bytes32(0).ok_or(-3)?;
    let msg = args.dynamic_bytes(1).ok_or(-3)?;
    if msg.is_empty() || msg.len() > MAX_SOCIAL_MSG_LEN {
        return Err(-59);
    }
    if !is_subgroup_member_internal(&registry, &slug, &caller) {
        return Err(ERR_NOT_SUBGROUP_MEMBER);
    }
    let msg_hps = storage::get_address(KEY_MESSAGING_HPS).ok_or(ERR_MESSAGING_NOT_CONFIGURED)?;
    if msg_hps == [0u8; 20] || !has_deployed_wasm_at(&msg_hps) {
        return Err(ERR_MESSAGING_NOT_CONFIGURED);
    }

    let chan_hash = company_group_channel_hash(&context::self_address(), &slug);
    ensure_messaging_channel_bound(&msg_hps, &chan_hash);

    let cd = CallEncoder::<4352>::new(const {
        selector("postAttributedMessage(bytes32,address,bytes)")
    })
    .push_bytes32(&chan_hash)
    .push_address(&caller)
    .push_u64(96)
    .push_dynamic_bytes_tail(msg);

    call::call_raw(&msg_hps, cd.as_slice()).map_err(|_| -66)?;
    events::emit(
        &[
            COMPANY_GROUP_MESSAGE_POSTED,
            slug,
            chan_hash,
            addr_topic(&caller),
        ],
        &(msg.len() as u64).to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_get_company_social_overview(args: &CalldataReader) -> Result<(), i32> {
    let viewer = args.address(0).unwrap_or([0u8; 20]);
    let registry = storage::get_address(KEY_REGISTRY).unwrap_or([0u8; 20]);
    let is_sov = storage::get_u64(KEY_SOVEREIGN_SEALED) == 1;
    let viewer_in_all = if registry != [0u8; 20] && viewer != [0u8; 20] {
        is_company_social_member_internal(&registry, &viewer)
    } else {
        false
    };
    let viewer_is_dir = if registry != [0u8; 20] && viewer != [0u8; 20] {
        is_active_consented_director(&registry, &viewer)
    } else {
        false
    };
    let c_state = storage::get_u64(KEY_STATE) as u8;

    let mut name_buf = [0u8; MAX_ENTITY_NAME_LEN];
    let nlen = load_entity_name_into(&mut name_buf);
    let mut jur_buf = [0u8; MAX_JURISDICTION_LEN];
    let jlen = storage::get_into(KEY_ENTITY_JURISDICTION, &mut jur_buf)
        .unwrap_or(0)
        .min(MAX_JURISDICTION_LEN);
    let mut reg_buf = [0u8; MAX_REG_ID_LEN];
    let rlen = storage::get_into(KEY_ENTITY_REG_ID, &mut reg_buf)
        .unwrap_or(0)
        .min(MAX_REG_ID_LEN);

    let msg_hps = storage::get_address(KEY_MESSAGING_HPS).unwrap_or([0u8; 20]);
    let all_chan = company_group_channel_hash(&context::self_address(), &SUBGROUP_ALL_MEMBERS);

    let mut all_members = [[0u8; 20]; MAX_SUBGROUP_MEMBERS];
    let all_cnt = if storage::get_u64(KEY_INIT) == 1 {
        enumerate_all_company_members(&mut all_members)
    } else {
        0
    };

    let sgrp_cnt = (storage::get_u64(KEY_SUBGROUP_CNT) as usize).min(MAX_COMPANY_SUBGROUPS);

    unsafe {
        let out = &mut *core::ptr::addr_of_mut!(SOCIAL_VIEW_SCRATCH);
        out[0] = u8::from(is_sov);
        out[1] = u8::from(viewer_in_all);
        out[2] = u8::from(viewer_is_dir);
        out[3] = c_state;
        out[4..6].copy_from_slice(&(nlen as u16).to_be_bytes());
        out[6..8].copy_from_slice(&(jlen as u16).to_be_bytes());
        out[8..10].copy_from_slice(&(rlen as u16).to_be_bytes());
        out[10..30].copy_from_slice(&msg_hps);
        out[30..62].copy_from_slice(&all_chan);
        out[62..64].copy_from_slice(&(all_cnt as u16).to_be_bytes());

        let mut pos = 65usize;
        out[pos..pos + nlen].copy_from_slice(&name_buf[..nlen]);
        pos += nlen;
        out[pos..pos + jlen].copy_from_slice(&jur_buf[..jlen]);
        pos += jlen;
        out[pos..pos + rlen].copy_from_slice(&reg_buf[..rlen]);
        pos += rlen;

        let mut m = 0usize;
        while m < all_cnt {
            out[pos..pos + 20].copy_from_slice(&all_members[m]);
            pos += 20;
            m += 1;
        }

        let mut written_sgrps = 0u8;
        let mut s = 0usize;
        while s < sgrp_cnt {
            if let Some(rec) = SubgroupRec::load(s) {
                let ll = rec.label_len as usize;
                let mc = rec.member_count as usize;
                let needed = 98 + ll + mc * 20;
                if pos + needed <= SOCIAL_VIEW_CAP {
                    let v_mem = viewer != [0u8; 20]
                        && registry != [0u8; 20]
                        && is_subgroup_member_internal(&registry, &rec.slug, &viewer);
                    out[pos..pos + 32].copy_from_slice(&rec.slug);
                    out[pos + 32..pos + 64].copy_from_slice(&rec.channel_hash);
                    out[pos + 64..pos + 84].copy_from_slice(&rec.creator_director);
                    out[pos + 84..pos + 92].copy_from_slice(&rec.created_blk.to_be_bytes());
                    out[pos + 92] = rec.active;
                    out[pos + 93] = u8::from(v_mem);
                    out[pos + 94..pos + 96].copy_from_slice(&(ll as u16).to_be_bytes());
                    out[pos + 96..pos + 98].copy_from_slice(&(mc as u16).to_be_bytes());
                    pos += 98;
                    out[pos..pos + ll].copy_from_slice(&rec.label[..ll]);
                    pos += ll;
                    let mut k = 0usize;
                    while k < mc {
                        out[pos..pos + 20].copy_from_slice(&rec.members[k]);
                        pos += 20;
                        k += 1;
                    }
                    written_sgrps += 1;
                }
            }
            s += 1;
        }
        out[64] = written_sgrps;
        ret::write(&out[..pos]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::governance::{CAP_EQUITY_SETTLEMENT, CAP_MERCHANT_PAYMENT, ROLE_ALL_MEMBERS_WEIGHT};
    use hps_sdk::{mock, selector};

    mod reg_stub {
        use hps_sdk::abi::CalldataReader;
        use hps_sdk::{ret, selector};
        pub fn dispatch(raw: &[u8]) -> i32 {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("isValidIdentity(address)") } {
                let a = args.address(0).unwrap();
                ret::write_bool(a[0] != 0xEE && a != [0u8; 20]);
                return 0;
            }
            if sel == const { selector("isValidAuthorizationHps(address)") } {
                let a = args.address(0).unwrap();
                ret::write_bool(a[0] == 0xA0);
                return 0;
            }
            -2
        }
    }

    mod auth_stub {
        use hps_sdk::abi::CalldataReader;
        use hps_sdk::{context, ret, selector, storage};
        pub fn dispatch(raw: &[u8]) -> i32 {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("consume(address,bytes32,bytes32,address)") } {
                if storage::get_u64(b"used") != 0 {
                    return -67;
                }
                let expected_target = storage::get_address(b"target").unwrap();
                let expected_pol = storage::get_bytes32(b"pol").unwrap();
                let expected_hash = storage::get_bytes32(b"hash").unwrap();
                if context::msg_sender() != expected_target {
                    return -66;
                }
                if args.bytes32(1).unwrap() != expected_pol
                    || args.bytes32(2).unwrap() != expected_hash
                {
                    return -66;
                }
                storage::set_u64(b"used", 1);
                ret::write_bool(true);
                return 0;
            }
            -2
        }
    }

    mod share_stub {
        use hps_sdk::abi::CalldataReader;
        use hps_sdk::{ret, selector, storage};
        pub fn dispatch(raw: &[u8]) -> i32 {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("balanceOf(address)") } {
                let holder = args.address(0).unwrap();
                ret::write_u64_word(storage::get_u64(&holder));
                return 0;
            }
            if sel == const { selector("totalOutstanding()") } {
                ret::write_u64_word(storage::get_u64(b"supply"));
                return 0;
            }
            if sel == const { selector("associatedCharter()") } {
                ret::write_address(&storage::get_address(b"charter").unwrap_or([0u8; 20]));
                return 0;
            }
            -2
        }
    }

    #[test]
    fn corporate_charter_lifecycle_scoped_fn_auth_roles_share_classes_and_modules() {
        mock::reset();
        let charter_addr = [0xC0; 20];
        let reg_addr = [0xB0; 20];
        let share_capital_hps = [0x5C; 20];
        let product_ledger_hps = [0x9D; 20];
        let pref_a_ledger = [0x5A; 20];
        let founder = [0x01; 20];
        let dir_2 = [0x02; 20];
        let pm_user = [0x03; 20];
        let role_cfo = keccak256(b"ROLE_CFO");
        let pol_dual_pm_cfo = keccak256(b"POLICY_DUAL_PM_CFO");

        mock::register_hps(reg_addr, reg_stub::dispatch);
        mock::register_hps(pref_a_ledger, share_stub::dispatch);

        // Seed 100,000 Preferred Shares A (50% conversion -> 50,000 common equiv; 1 vote per common)
        mock::set_self_address(pref_a_ledger);
        storage::set_u64(&founder, 100_000);
        storage::set_u64(b"supply", 200_000);

        let mut roles_blob = Vec::new();
        roles_blob.extend_from_slice(&4u16.to_be_bytes());
        // ROLE_SHAREHOLDER (0 explicit members), ROLE_DIRECTOR (2 members), ROLE_PRODUCT_MANAGER (0), ROLE_CFO (0)
        for (rid, members) in [
            (ROLE_SHAREHOLDER, &[][..]),
            (ROLE_DIRECTOR, &[founder, dir_2][..]),
            (ROLE_PRODUCT_MANAGER, &[][..]),
            (role_cfo, &[][..]),
        ] {
            roles_blob.extend_from_slice(&rid);
            roles_blob.extend_from_slice(&(members.len() as u16).to_be_bytes());
            for m in members {
                roles_blob.extend_from_slice(m);
            }
        }

        let sh_spec = PolicySpec::new(100)
            .add_stage(StageSpec::for_role(ROLE_SHAREHOLDER, 75, 50).unwrap())
            .unwrap();
        let board_spec = PolicySpec::new(100)
            .add_stage(StageSpec::for_role(ROLE_DIRECTOR, ROLE_ALL_MEMBERS_WEIGHT, 50).unwrap())
            .unwrap();
        let pm_spec = PolicySpec::new(100)
            .add_stage(StageSpec::for_role(ROLE_PRODUCT_MANAGER, 1, 50).unwrap())
            .unwrap();
        let dual_spec = PolicySpec::new(100)
            .add_stage(StageSpec::for_role(ROLE_PRODUCT_MANAGER, 1, 50).unwrap())
            .unwrap()
            .add_stage(StageSpec::for_role(role_cfo, 1, 50).unwrap())
            .unwrap();

        let mut policies_blob = Vec::new();
        let pols = [
            (POLICY_FIRST_SHAREHOLDER_RESOLUTION, &sh_spec),
            (POLICY_SUPER_GOVERNANCE, &sh_spec),
            (POLICY_BOARD_RESOLUTION, &board_spec),
            (POLICY_PRODUCT_MANAGEMENT, &pm_spec),
            (pol_dual_pm_cfo, &dual_spec),
        ];
        policies_blob.extend_from_slice(&(pols.len() as u16).to_be_bytes());
        for (pid, sp) in pols {
            let mut enc = [0u8; 512];
            let n = sp.encode(&mut enc).unwrap();
            policies_blob.extend_from_slice(&[0u8; 20]);
            policies_blob.extend_from_slice(&pid);
            policies_blob.extend_from_slice(&(n as u16).to_be_bytes());
            policies_blob.extend_from_slice(&enc[..n]);
        }

        let sel_prod_set_price = selector("setProductPrice(bytes32,uint64,address)");
        let fn_rules = [
            FunctionAuthRule::for_charter(SEL_ACTIVATE_CHARTER, POLICY_FIRST_SHAREHOLDER_RESOLUTION),
            FunctionAuthRule::for_charter(SEL_SET_FUNCTION_AUTH, POLICY_SUPER_GOVERNANCE),
            FunctionAuthRule::for_charter(SEL_GRANT_ROLE, POLICY_BOARD_RESOLUTION),
            FunctionAuthRule::for_target(
                product_ledger_hps,
                sel_prod_set_price,
                POLICY_PRODUCT_MANAGEMENT,
            ),
        ];
        let mut fn_auths_blob = Vec::new();
        fn_auths_blob.extend_from_slice(&(fn_rules.len() as u16).to_be_bytes());
        for r in &fn_rules {
            fn_auths_blob.extend_from_slice(&r.encode());
        }

        let mut sc_blob = Vec::new();
        sc_blob.extend_from_slice(&1u16.to_be_bytes());
        sc_blob.extend_from_slice(
            &ShareClassSpec {
                ledger: pref_a_ledger,
                votes_per_share: 1,
                conversion_numer: 1,
                conversion_denom: 2,
            }
            .encode(),
        );

        let mut mods_blob = Vec::new();
        mods_blob.extend_from_slice(&2u16.to_be_bytes());
        mods_blob.extend_from_slice(
            &AuthorizedModuleSpec::new(share_capital_hps, CAP_EQUITY_SETTLEMENT).encode(),
        );
        mods_blob.extend_from_slice(
            &AuthorizedModuleSpec::new(product_ledger_hps, CAP_MERCHANT_PAYMENT).encode(),
        );

        // Initialize CorporateCharter via 6-arg `initializeWithGovernance`
        mock::set_self_address(charter_addr);
        mock::set_sender(founder);
        mock::set_block_number(10);

        let mut init_cd = Vec::new();
        init_cd.extend_from_slice(&selector(
            "initializeWithGovernance(address,bytes,bytes,bytes,bytes,bytes)",
        ));
        let mut head = [0u8; 32 * 6];
        head[12..32].copy_from_slice(&reg_addr);
        let blobs: [&[u8]; 5] = [
            &roles_blob,
            &policies_blob,
            &fn_auths_blob,
            &sc_blob,
            &mods_blob,
        ];
        let mut tail = Vec::new();
        for (i, b) in blobs.iter().enumerate() {
            let off = (32 * 6 + tail.len()) as u64;
            head[(i + 1) * 32 + 24..(i + 1) * 32 + 32].copy_from_slice(&off.to_be_bytes());
            let mut lword = [0u8; 32];
            lword[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
            tail.extend_from_slice(&lword);
            let padded = (b.len() + 31) & !31;
            let start = tail.len();
            tail.resize(start + padded, 0);
            tail[start..start + b.len()].copy_from_slice(b);
        }
        init_cd.extend_from_slice(&head);
        init_cd.extend_from_slice(&tail);
        assert_eq!(dispatch_calldata(&init_cd), 0);

        // Pre-activation: state == PENDING_RATIFICATION (1), isAuthorizedModule == false!
        assert_eq!(dispatch_calldata(&selector("state()")), 0);
        assert_eq!(
            u64::from_be_bytes(mock::take_return_data()[24..32].try_into().unwrap()),
            CHARTER_STATE_PENDING_RATIFICATION
        );
        let mod_chk_cd = CallEncoder::<96>::new(selector("isAuthorizedModule(address,bytes32)"))
            .push_address(&share_capital_hps)
            .push_bytes32(&CAP_EQUITY_SETTLEMENT);
        assert_eq!(dispatch_calldata(mod_chk_cd.as_slice()), 0);
        assert_eq!(mock::take_return_data()[31], 0);

        // Mutations (e.g. grantRole) MUST revert with ERR_CHARTER_NOT_ACTIVE (-91) before activation!
        let grant_cd = CallEncoder::<128>::new(SEL_GRANT_ROLE)
            .push_bytes32(&ROLE_PRODUCT_MANAGER)
            .push_address(&pm_user)
            .push_address(&[0xA0; 20]);
        assert_eq!(dispatch_calldata(grant_cd.as_slice()), ERR_CHARTER_NOT_ACTIVE);

        // Pass First Shareholder Resolution (`activateCharter`)
        assert_eq!(dispatch_calldata(&selector("hashActivateCharter()")), 0);
        let act_hash: [u8; 32] = mock::take_return_data().try_into().unwrap();
        let auth_act = [0xA0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        mock::register_hps(auth_act, auth_stub::dispatch);
        mock::set_self_address(auth_act);
        storage::set_address(b"target", &charter_addr);
        storage::set(b"pol", &POLICY_FIRST_SHAREHOLDER_RESOLUTION);
        storage::set(b"hash", &act_hash);

        mock::set_self_address(charter_addr);
        mock::set_sender(founder);
        let act_cd = CallEncoder::<64>::new(SEL_ACTIVATE_CHARTER).push_address(&auth_act);
        // `dir_2` was named as an Initial Director by `founder`, so `activateCharter` MUST revert
        // with `ERR_DIRECTOR_CONSENT_REQUIRED (-96)` until `dir_2` signs `consentToDirectorship()`!
        assert_eq!(
            dispatch_calldata(act_cd.as_slice()),
            ERR_DIRECTOR_CONSENT_REQUIRED
        );
        assert_eq!(dispatch_calldata(&selector("unconsentedDirectorCount()")), 0);
        assert_eq!(
            u64::from_be_bytes(mock::take_return_data()[24..32].try_into().unwrap()),
            1
        );

        // `dir_2` signs personal `consentToDirectorship()`
        mock::set_sender(dir_2);
        assert_eq!(dispatch_calldata(&selector("consentToDirectorship()")), 0);
        assert_eq!(mock::take_return_data()[31], 1);
        assert_eq!(dispatch_calldata(&selector("allDirectorsConsented()")), 0);
        assert_eq!(mock::take_return_data()[31], 1);

        // Now `activateCharter` succeeds (even without minority non-director shareholders blocking!)
        mock::set_sender(founder);
        assert_eq!(dispatch_calldata(act_cd.as_slice()), 0);
        assert_eq!(dispatch_calldata(&selector("isActive()")), 0);
        assert_eq!(mock::take_return_data()[31], 1);

        // Post-activation `addDirector` for an external nominee (`dir_3`) MUST await `dir_3`'s consent!
        let dir_3 = [0x04; 20];
        let h_add_cd =
            CallEncoder::<64>::new(selector("hashAddDirector(address)")).push_address(&dir_3);
        assert_eq!(dispatch_calldata(h_add_cd.as_slice()), 0);
        let add_hash: [u8; 32] = mock::take_return_data().try_into().unwrap();
        let auth_add = [0xA0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];
        mock::register_hps(auth_add, auth_stub::dispatch);
        mock::set_self_address(auth_add);
        storage::set_address(b"target", &charter_addr);
        storage::set(b"pol", &POLICY_SUPER_GOVERNANCE);
        storage::set(b"hash", &add_hash);

        mock::set_self_address(charter_addr);
        mock::set_sender(founder);
        let add_dir_cd = CallEncoder::<96>::new(SEL_ADD_DIRECTOR)
            .push_address(&dir_3)
            .push_address(&auth_add);
        assert_eq!(dispatch_calldata(add_dir_cd.as_slice()), 0);
        // Active directorCount is still 2 while `dir_3` is pending consent!
        assert_eq!(
            u64::from_be_bytes(mock::take_return_data()[24..32].try_into().unwrap()),
            2
        );
        let chk_dir3 =
            CallEncoder::<64>::new(selector("isDirector(address)")).push_address(&dir_3);
        assert_eq!(dispatch_calldata(chk_dir3.as_slice()), 0);
        assert_eq!(mock::take_return_data()[31], 0);
        let chk_pend3 =
            CallEncoder::<64>::new(selector("isPendingDirector(address)")).push_address(&dir_3);
        assert_eq!(dispatch_calldata(chk_pend3.as_slice()), 0);
        assert_eq!(mock::take_return_data()[31], 1);

        // Once `dir_3` signs `consentToDirectorship()`, they immediately join the active Board!
        mock::set_sender(dir_3);
        assert_eq!(dispatch_calldata(&selector("consentToDirectorship()")), 0);
        assert_eq!(dispatch_calldata(chk_dir3.as_slice()), 0);
        assert_eq!(mock::take_return_data()[31], 1);
        assert_eq!(dispatch_calldata(chk_pend3.as_slice()), 0);
        assert_eq!(mock::take_return_data()[31], 0);
        assert_eq!(dispatch_calldata(&selector("directorCount()")), 0);
        assert_eq!(
            u64::from_be_bytes(mock::take_return_data()[24..32].try_into().unwrap()),
            3
        );
        mock::set_sender(founder);

        // Modules pre-registered at construction are now active!
        assert_eq!(dispatch_calldata(mod_chk_cd.as_slice()), 0);
        assert_eq!(mock::take_return_data()[31], 1);

        // Check convertedCommonTotals: founder has 100k Pref A @ 1/2 = 50k common; company has 200k @ 1/2 = 100k common
        let tot_cd = CallEncoder::<64>::new(selector("convertedCommonTotals(address)"))
            .push_address(&founder);
        assert_eq!(dispatch_calldata(tot_cd.as_slice()), 0);
        let tot_ret = mock::take_return_data();
        assert_eq!(u64::from_be_bytes(tot_ret[24..32].try_into().unwrap()), 50_000);
        assert_eq!(u64::from_be_bytes(tot_ret[56..64].try_into().unwrap()), 100_000);

        // Rotate `(product_ledger_hps, sel_prod_set_price)` from POLICY_PRODUCT_MANAGEMENT -> pol_dual_pm_cfo
        let h_rot_cd =
            CallEncoder::<128>::new(selector("hashSetFunctionAuth(address,bytes4,bytes32)"))
                .push_address(&product_ledger_hps)
                .push_bytes4(&sel_prod_set_price)
                .push_bytes32(&pol_dual_pm_cfo);
        assert_eq!(dispatch_calldata(h_rot_cd.as_slice()), 0);
        let rot_hash: [u8; 32] = mock::take_return_data().try_into().unwrap();

        let auth_rot = [0xA0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        mock::register_hps(auth_rot, auth_stub::dispatch);
        mock::set_self_address(auth_rot);
        storage::set_address(b"target", &charter_addr);
        storage::set(b"pol", &POLICY_SUPER_GOVERNANCE);
        storage::set(b"hash", &rot_hash);

        mock::set_self_address(charter_addr);
        let rot_cd = CallEncoder::<160>::new(SEL_SET_FUNCTION_AUTH)
            .push_address(&product_ledger_hps)
            .push_bytes4(&sel_prod_set_price)
            .push_bytes32(&pol_dual_pm_cfo)
            .push_address(&auth_rot);
        assert_eq!(dispatch_calldata(rot_cd.as_slice()), 0);

        let q_fn = CallEncoder::<96>::new(selector("getFunctionAuth(address,bytes4)"))
            .push_address(&product_ledger_hps)
            .push_bytes4(&sel_prod_set_price);
        assert_eq!(dispatch_calldata(q_fn.as_slice()), 0);
        assert_eq!(mock::take_return_data(), pol_dual_pm_cfo);
    }

    #[test]
    fn security_audit_blocks_zero_auth_takeovers_board_role_escalation_and_downgrades() {
        mock::reset();
        let charter_addr = [0xC1; 20];
        let reg_addr = [0xB0; 20];
        let share_capital_hps = [0x5C; 20];
        let fake_module = [0x66; 20];
        let common_ledger = [0x51; 20];
        let fake_ledger = [0x59; 20];
        let founder = [0x01; 20];
        let rogue_dir = [0x02; 20];
        let stranger = [0x09; 20];
        let treasury_id = [0x07; 20];

        mock::register_hps(reg_addr, reg_stub::dispatch);
        mock::register_hps(common_ledger, share_stub::dispatch);
        mock::register_hps(fake_ledger, share_stub::dispatch);
        mock::register_hps(share_capital_hps, share_stub::dispatch);
        mock::register_hps(fake_module, share_stub::dispatch);

        mock::set_self_address(common_ledger);
        storage::set_address(b"charter", &charter_addr);
        storage::set_u64(&founder, 80_000);
        storage::set_u64(&rogue_dir, 20_000);
        storage::set_u64(b"supply", 100_000);

        mock::set_self_address(share_capital_hps);
        storage::set_address(b"charter", &charter_addr);

        let mut roles_blob = Vec::new();
        roles_blob.extend_from_slice(&2u16.to_be_bytes());
        for (rid, members) in [
            (ROLE_SHAREHOLDER, &[][..]),
            (ROLE_DIRECTOR, &[founder, rogue_dir][..]),
        ] {
            roles_blob.extend_from_slice(&rid);
            roles_blob.extend_from_slice(&(members.len() as u16).to_be_bytes());
            for m in members {
                roles_blob.extend_from_slice(m);
            }
        }

        let pol_super = PolicySpec::new(100)
            .add_stage(
                StageSpec::new(7_500, 50)
                    .add_role(ROLE_SHAREHOLDER, 1)
                    .unwrap(),
            )
            .unwrap();
        let pol_board = PolicySpec::new(100)
            .add_stage(
                StageSpec::new(2, 50)
                    .add_member(founder, 1)
                    .unwrap()
                    .add_member(rogue_dir, 1)
                    .unwrap(),
            )
            .unwrap();
        let mut policies_blob = Vec::new();
        policies_blob.extend_from_slice(&3u16.to_be_bytes());
        for (pid, spec) in [
            (POLICY_SUPER_GOVERNANCE, &pol_super),
            (POLICY_FIRST_SHAREHOLDER_RESOLUTION, &pol_super),
            (POLICY_BOARD_RESOLUTION, &pol_board),
        ] {
            let mut sb = [0u8; 512];
            let slen = spec.encode(&mut sb).unwrap();
            policies_blob.extend_from_slice(&[0u8; 20]);
            policies_blob.extend_from_slice(&pid);
            policies_blob.extend_from_slice(&(slen as u16).to_be_bytes());
            policies_blob.extend_from_slice(&sb[..slen]);
        }

        let mut sc_blob = Vec::new();
        sc_blob.extend_from_slice(&1u16.to_be_bytes());
        sc_blob.extend_from_slice(
            &ShareClassSpec {
                ledger: common_ledger,
                votes_per_share: 1,
                conversion_numer: 1,
                conversion_denom: 1,
            }
            .encode(),
        );
        let mut mod_blob = Vec::new();
        mod_blob.extend_from_slice(&1u16.to_be_bytes());
        mod_blob.extend_from_slice(
            &AuthorizedModuleSpec {
                module_hps: share_capital_hps,
                capability: CAP_EQUITY_SETTLEMENT,
            }
            .encode(),
        );

        mock::set_self_address(charter_addr);
        mock::set_sender(founder);
        let mut init_cd = Vec::new();
        init_cd.extend_from_slice(&selector(
            "initializeWithGovernance(address,bytes,bytes,bytes,bytes,bytes)",
        ));
        let blobs: [&[u8]; 5] = [&roles_blob, &policies_blob, &[], &sc_blob, &mod_blob];
        let mut head = [0u8; 6 * 32];
        head[12..32].copy_from_slice(&reg_addr);
        let mut tail = Vec::new();
        for (i, b) in blobs.iter().enumerate() {
            let off = 6 * 32 + tail.len();
            head[(i + 1) * 32 + 24..(i + 2) * 32].copy_from_slice(&(off as u64).to_be_bytes());
            let mut len_w = [0u8; 32];
            len_w[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
            tail.extend_from_slice(&len_w);
            let pad_len = (b.len() + 31) & !31;
            let start = tail.len();
            tail.resize(start + pad_len, 0);
            tail[start..start + b.len()].copy_from_slice(b);
        }
        init_cd.extend_from_slice(&head);
        init_cd.extend_from_slice(&tail);
        assert_eq!(dispatch_calldata(&init_cd), 0);

        mock::set_sender(rogue_dir);
        assert_eq!(dispatch_calldata(&selector("consentToDirectorship()")), 0);
        assert_eq!(dispatch_calldata(&selector("hashActivateCharter()")), 0);
        let act_hash: [u8; 32] = mock::take_return_data().try_into().unwrap();
        let auth_act = [0xA0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        mock::register_hps(auth_act, auth_stub::dispatch);
        mock::set_self_address(auth_act);
        storage::set_address(b"target", &charter_addr);
        storage::set(b"pol", &POLICY_FIRST_SHAREHOLDER_RESOLUTION);
        storage::set(b"hash", &act_hash);
        mock::set_self_address(charter_addr);
        mock::set_sender(founder);
        assert_eq!(
            dispatch_calldata(
                CallEncoder::<64>::new(SEL_ACTIVATE_CHARTER)
                    .push_address(&auth_act)
                    .as_slice()
            ),
            0
        );

        // 1. CRITICAL-02: Rogue director attempting zero-auth `registerShareClass(..., 0x0)` or `authorizeModule(..., 0x0)` MUST REVERT!
        mock::set_sender(rogue_dir);
        let zero_reg_sc = CallEncoder::<192>::new(SEL_REGISTER_SHARE_CLASS)
            .push_address(&fake_ledger)
            .push_u64(1_000_000)
            .push_u64(1_000_000)
            .push_u64(1)
            .push_address(&[0u8; 20]);
        assert!(dispatch_calldata(zero_reg_sc.as_slice()) < 0);

        let zero_auth_mod = CallEncoder::<160>::new(SEL_AUTHORIZE_MODULE)
            .push_address(&fake_module)
            .push_bytes32(&CAP_EQUITY_SETTLEMENT)
            .push_bool(true)
            .push_address(&[0u8; 20]);
        assert!(dispatch_calldata(zero_auth_mod.as_slice()) < 0);

        // 2. HIGH-08: Board attempting to grant `ROLE_DIRECTOR` or `ROLE_SHAREHOLDER` via `grantRole` MUST REVERT (-103)!
        let grant_dir = CallEncoder::<128>::new(SEL_GRANT_ROLE)
            .push_bytes32(&ROLE_DIRECTOR)
            .push_address(&stranger)
            .push_address(&[0xA0; 20]);
        assert_eq!(
            dispatch_calldata(grant_dir.as_slice()),
            ERR_RESERVED_GOVERNANCE_ROLE
        );
        let grant_sh = CallEncoder::<128>::new(SEL_GRANT_ROLE)
            .push_bytes32(&ROLE_SHAREHOLDER)
            .push_address(&stranger)
            .push_address(&[0xA0; 20]);
        assert_eq!(
            dispatch_calldata(grant_sh.as_slice()),
            ERR_RESERVED_GOVERNANCE_ROLE
        );

        // 3. HIGH-08: Zero-share stranger attempting `signShareholdersAgreement` MUST REVERT (-75)!
        mock::set_sender(stranger);
        let sha_hash = hps_sdk::governance::compute_sha_doc_hash(&charter_addr);
        let sign_sha = CallEncoder::<64>::new(selector("signShareholdersAgreement(bytes32)"))
            .push_bytes32(&sha_hash);
        assert_eq!(
            dispatch_calldata(sign_sha.as_slice()),
            ERR_NOT_EXISTING_SHAREHOLDER
        );

        // 4. HIGH-08: Attempting to downgrade constitutional `SEL_ADD_DIRECTOR` to `POLICY_BOARD_RESOLUTION` MUST REVERT (-108)!
        mock::set_sender(founder);
        let downgrade_cd = CallEncoder::<160>::new(SEL_SET_FUNCTION_AUTH)
            .push_address(&charter_addr)
            .push_bytes4(&SEL_ADD_DIRECTOR)
            .push_bytes32(&POLICY_BOARD_RESOLUTION)
            .push_address(&[0xA0; 20]);
        assert_eq!(
            dispatch_calldata(downgrade_cd.as_slice()),
            ERR_GOVERNANCE_DOWNGRADE
        );

        // 5. Governed `setTreasuryAccount` updates `treasuryAccount()` cleanly!
        let h_tr_cd = CallEncoder::<64>::new(selector("hashSetTreasuryAccount(address)"))
            .push_address(&treasury_id);
        assert_eq!(dispatch_calldata(h_tr_cd.as_slice()), 0);
        let tr_hash: [u8; 32] = mock::take_return_data().try_into().unwrap();
        let auth_tr = [0xA0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        mock::register_hps(auth_tr, auth_stub::dispatch);
        mock::set_self_address(auth_tr);
        storage::set_address(b"target", &charter_addr);
        storage::set(b"pol", &POLICY_SUPER_GOVERNANCE);
        storage::set(b"hash", &tr_hash);

        mock::set_self_address(charter_addr);
        let set_tr_cd = CallEncoder::<96>::new(SEL_SET_TREASURY)
            .push_address(&treasury_id)
            .push_address(&auth_tr);
        assert_eq!(dispatch_calldata(set_tr_cd.as_slice()), 0);
        assert_eq!(dispatch_calldata(&selector("treasuryAccount()")), 0);
        assert_eq!(&mock::take_return_data()[12..32], &treasury_id);

        // 6. HIGH-11: `validateCapitalProcessAuth` checks 9-word `equityFinancingTerms` word 7 (`preMoneyCommon`):
        //    succeeds when `preMoneyCommon == 100_000` (even when `maxOwnershipBps == 2_000`), and reverts with
        //    `ERR_STALE_CAPITAL_SNAPSHOT (-106)` when `preMoneyCommon != 100_000`!
        let auth_eq_ok = [0xA0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];
        let auth_eq_stale = [0xA0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4];
        for (a, pre_snap) in [(auth_eq_ok, 100_000u64), (auth_eq_stale, 80_000u64)] {
            mock::register_hps(a, |raw| {
                let Some((sel, _)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("charter()") } {
                    ret::write_address(&[0xC1; 20]);
                    return 0;
                }
                if sel == const { selector("policyId()") } {
                    ret::write_word(&POLICY_SHARE_ISSUANCE_AUCTION);
                    return 0;
                }
                if sel == const { selector("hasFailedBidsStage()") } {
                    ret::write_bool(false);
                    return 0;
                }
                if sel == const { selector("activeStep1BidCount()") } {
                    ret::write_u64_word(2);
                    return 0;
                }
                if sel == const { selector("isReadyToConsume()") } {
                    ret::write_bool(true);
                    return 0;
                }
                if sel == const { selector("equityFinancingTerms()") } {
                    let mut out = [0u8; 9 * 32];
                    out[24..32].copy_from_slice(&1u64.to_be_bytes()); // [0] isEquityFinancing
                    out[32 + 24..64].copy_from_slice(&3u64.to_be_bytes()); // [1] classCode
                    out[2 * 32 + 24..3 * 32].copy_from_slice(&1u64.to_be_bytes()); // [2] convRate
                    out[3 * 32 + 24..4 * 32].copy_from_slice(&1_000_000u64.to_be_bytes()); // [3] minRaise
                    out[4 * 32 + 24..5 * 32].copy_from_slice(&2_000u64.to_be_bytes()); // [4] maxOwnershipBps
                    out[5 * 32 + 24..6 * 32].copy_from_slice(&25_000u64.to_be_bytes()); // [5] targetShares
                    out[6 * 32 + 24..7 * 32].copy_from_slice(&40u64.to_be_bytes()); // [6] offerPrice
                    out[7 * 32 + 24..8 * 32]
                        .copy_from_slice(&storage::get_u64(b"pre_snap").to_be_bytes()); // [7] preMoneyCommon
                    out[8 * 32 + 24..9 * 32].copy_from_slice(&40_000u64.to_be_bytes()); // [8] subscribedAtOrAboveOffer
                    ret::write(&out);
                    return 0;
                }
                -2
            });
            mock::set_self_address(a);
            storage::set_u64(b"pre_snap", pre_snap);
        }
        mock::set_self_address(charter_addr);
        let val_sel = selector("validateCapitalProcessAuth(address)");
        assert_eq!(
            dispatch_calldata(
                CallEncoder::<64>::new(val_sel)
                    .push_address(&auth_eq_ok)
                    .as_slice()
            ),
            0
        );
        assert_eq!(
            dispatch_calldata(
                CallEncoder::<64>::new(val_sel)
                    .push_address(&auth_eq_stale)
                    .as_slice()
            ),
            ERR_STALE_CAPITAL_SNAPSHOT
        );
    }

    #[test]
    fn casts_superlexicon_in_stone_blocks_imposters_and_manages_company_social_and_dev_subgroups() {
        use hps_sdk::governance::SUBGROUP_DEVELOPERS;

        mock::reset();
        let slx_charter = [0x51; 20];
        let imposter_charter = [0x99; 20];
        let reg_addr = [0xB0; 20];
        let hfs_reg = [0xBB; 20];
        let msg_hps = [0xCC; 20];
        let slx_ord_ledger = [0x52; 20];

        // Founders & Developer
        let manogaran_id = [0x11; 20];
        let manogaran_eoa = [0xE1; 20];
        let sarah_id = [0x12; 20];
        let sarah_eoa = [0xE2; 20];
        let external_dev_id = [0x13; 20];
        let external_dev_eoa = [0xE3; 20];
        let stranger_id = [0x19; 20];

        mock::register_hps_with_code_hash(reg_addr, [0x71; 32], reg_stub::dispatch);
        mock::register_hps_with_code_hash(slx_ord_ledger, [0x72; 32], share_stub::dispatch);
        mock::register_hps_with_code_hash(slx_charter, [0x73; 32], dispatch_calldata);
        mock::register_hps_with_code_hash(imposter_charter, [0x73; 32], dispatch_calldata);

        // Stub HfsRegistry pinning `slx_charter` as sovereignCharter()
        mock::register_hps_with_code_hash(hfs_reg, [0x74; 32], |raw| {
            let Some((sel, _)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("sovereignCharter()") } {
                ret::write_address(&[0x51; 20]);
                return 0;
            }
            -2
        });

        // Stub Messaging HFS (`bindChannelController` + `postAttributedMessage`)
        mock::register_hps_with_code_hash(msg_hps, [0x75; 32], |raw| {
            let Some((sel, _)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("bindChannelController(bytes32,address)") } {
                storage::set_u64(b"bound_cnt", storage::get_u64(b"bound_cnt") + 1);
                return 0;
            }
            if sel == const { selector("postAttributedMessage(bytes32,address,bytes)") } {
                storage::set_u64(b"msg_cnt", storage::get_u64(b"msg_cnt") + 1);
                return 0;
            }
            -2
        });

        // Stub Identity HFS instances mapping each Identity -> owner EOA + recording `notifyHfsAssociation`
        for (id_addr, eoa_addr) in [
            (manogaran_id, manogaran_eoa),
            (sarah_id, sarah_eoa),
            (external_dev_id, external_dev_eoa),
        ] {
            mock::register_hps_with_code_hash(id_addr, [0x76; 32], |raw| {
                let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
                if sel == const { selector("isAuthorized(address)") } {
                    let cand = args.address(0).unwrap_or([0u8; 20]);
                    let own = storage::get_address(b"owner").unwrap_or([0u8; 20]);
                    ret::write_bool(cand == own);
                    return 0;
                }
                if sel == const { selector("owner()") } {
                    let own = storage::get_address(b"owner").unwrap_or([0u8; 20]);
                    ret::write_address(&own);
                    return 0;
                }
                if sel == const { selector("notifyHfsAssociation(address,bytes32,string)") } {
                    storage::set_u64(b"notified", storage::get_u64(b"notified") + 1);
                    ret::write_u64_word(2);
                    return 0;
                }
                -2
            });
            mock::set_self_address(id_addr);
            storage::set_address(b"owner", &eoa_addr);
        }

        // Seed 100,000 shares solely to Manogaran Thanabalan on SLX-ORD ledger
        mock::set_self_address(slx_ord_ledger);
        storage::set_address(b"charter", &slx_charter);
        storage::set_u64(&manogaran_id, 100_000);
        storage::set_u64(b"supply", 100_000);

        // Build governance blobs: Directors = [Manogaran Thanabalan, Sarah Jean Rodrigues]
        let mut roles_blob = Vec::new();
        roles_blob.extend_from_slice(&2u16.to_be_bytes());
        for (rid, members) in [
            (ROLE_SHAREHOLDER, &[][..]),
            (ROLE_DIRECTOR, &[manogaran_id, sarah_id][..]),
        ] {
            roles_blob.extend_from_slice(&rid);
            roles_blob.extend_from_slice(&(members.len() as u16).to_be_bytes());
            for m in members {
                roles_blob.extend_from_slice(m);
            }
        }
        let pol_super = PolicySpec::new(100)
            .add_stage(StageSpec::new(7_500, 50).add_role(ROLE_SHAREHOLDER, 1).unwrap())
            .unwrap();
        let pol_board = PolicySpec::new(100)
            .add_stage(
                StageSpec::new(2, 50)
                    .add_member(manogaran_id, 1)
                    .unwrap()
                    .add_member(sarah_id, 1)
                    .unwrap(),
            )
            .unwrap();
        let mut policies_blob = Vec::new();
        policies_blob.extend_from_slice(&3u16.to_be_bytes());
        for (pid, spec) in [
            (POLICY_SUPER_GOVERNANCE, &pol_super),
            (POLICY_FIRST_SHAREHOLDER_RESOLUTION, &pol_super),
            (POLICY_BOARD_RESOLUTION, &pol_board),
        ] {
            let mut sb = [0u8; 512];
            let slen = spec.encode(&mut sb).unwrap();
            policies_blob.extend_from_slice(&[0u8; 20]);
            policies_blob.extend_from_slice(&pid);
            policies_blob.extend_from_slice(&(slen as u16).to_be_bytes());
            policies_blob.extend_from_slice(&sb[..slen]);
        }
        let mut sc_blob = Vec::new();
        sc_blob.extend_from_slice(&1u16.to_be_bytes());
        sc_blob.extend_from_slice(
            &ShareClassSpec {
                ledger: slx_ord_ledger,
                votes_per_share: 1,
                conversion_numer: 1,
                conversion_denom: 1,
            }
            .encode(),
        );

        let encode_cfg_entity =
            |name: &[u8], jur: &[u8], reg_id: &[u8], hreg: &[u8; 20], mhps: &[u8; 20]| -> Vec<u8> {
                let mut cd = Vec::new();
                cd.extend_from_slice(&selector(
                    "configureEntityAndSocial(string,string,string,address,address)",
                ));
                let mut head = [0u8; 5 * 32];
                head[3 * 32 + 12..4 * 32].copy_from_slice(hreg);
                head[4 * 32 + 12..5 * 32].copy_from_slice(mhps);
                let mut tail = Vec::new();
                for (i, b) in [name, jur, reg_id].iter().enumerate() {
                    let off = 5 * 32 + tail.len();
                    head[i * 32 + 24..(i + 1) * 32].copy_from_slice(&(off as u64).to_be_bytes());
                    let mut lw = [0u8; 32];
                    lw[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
                    tail.extend_from_slice(&lw);
                    let pad = (b.len() + 31) & !31;
                    let st = tail.len();
                    tail.resize(st + pad, 0);
                    tail[st..st + b.len()].copy_from_slice(b);
                }
                cd.extend_from_slice(&head);
                cd.extend_from_slice(&tail);
                cd
            };

        let init_charter_at = |addr: [u8; 20], sender: [u8; 20]| {
            let mut init_cd = Vec::new();
            init_cd.extend_from_slice(&selector(
                "initializeWithGovernance(address,bytes,bytes,bytes,bytes,bytes)",
            ));
            let blobs: [&[u8]; 5] = [&roles_blob, &policies_blob, &[], &sc_blob, &[]];
            let mut head = [0u8; 6 * 32];
            head[12..32].copy_from_slice(&reg_addr);
            let mut tail = Vec::new();
            for (i, b) in blobs.iter().enumerate() {
                let off = 6 * 32 + tail.len();
                head[(i + 1) * 32 + 24..(i + 2) * 32]
                    .copy_from_slice(&(off as u64).to_be_bytes());
                let mut len_w = [0u8; 32];
                len_w[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
                tail.extend_from_slice(&len_w);
                let pad_len = (b.len() + 31) & !31;
                let start = tail.len();
                tail.resize(start + pad_len, 0);
                tail[start..start + b.len()].copy_from_slice(b);
            }
            init_cd.extend_from_slice(&head);
            init_cd.extend_from_slice(&tail);
            assert!(mock::transact_as(sender, addr, &init_cd).is_ok());
        };

        // 1. Imposter charter attempting to claim "Superlexicon Pte. Ltd." or confusable names MUST REVERT (-110)!
        init_charter_at(imposter_charter, stranger_id);
        for spoof in [
            "Superlexicon Pte. Ltd.",
            "Super1exic0n Labs",
            "Ѕupеrlехісоn Pte Ltd",
            "Super-Lexcon SG",
        ] {
            let bad = encode_cfg_entity(spoof.as_bytes(), b"Singapore", b"", &hfs_reg, &msg_hps);
            assert_eq!(
                mock::transact_as(stranger_id, imposter_charter, &bad),
                Err(ERR_RESERVED_ENTITY_NAME)
            );
        }

        // 2. Canonical sovereign `slx_charter` casts `Superlexicon Pte. Ltd.` (Singapore) in stone!
        init_charter_at(slx_charter, manogaran_id);
        let ok_cfg = encode_cfg_entity(
            b"Superlexicon Pte. Ltd.",
            b"Singapore",
            b"",
            &hfs_reg,
            &msg_hps,
        );
        assert!(mock::transact_as(manogaran_id, slx_charter, &ok_cfg).is_ok());

        // Sarah consents to directorship & Manogaran (100,000 shares = 100%) activates the charter
        assert!(
            mock::transact_as(sarah_id, slx_charter, &selector("consentToDirectorship()")).is_ok()
        );
        let sov_res =
            mock::transact_as(manogaran_id, slx_charter, &selector("isSovereignSuperlexicon()"))
                .unwrap();
        assert_eq!(sov_res[31], 1);

        // 3. Automatic Company-Wide Social Group (`All Members`): both Manogaran and Sarah are members immediately!
        for member in [manogaran_id, sarah_id] {
            let chk = CallEncoder::<64>::new(selector("isCompanySocialMember(address)"))
                .push_address(&member);
            assert_eq!(
                mock::transact_as(member, slx_charter, chk.as_slice()).unwrap()[31],
                1
            );
        }
        let chk_stranger = CallEncoder::<64>::new(selector("isCompanySocialMember(address)"))
            .push_address(&stranger_id);
        assert_eq!(
            mock::transact_as(stranger_id, slx_charter, chk_stranger.as_slice()).unwrap()[31],
            0
        );

        // Sarah can immediately chat in `All Members` (`[0u8; 32]`), while stranger is blocked (`-114`)!
        let post_all = CallEncoder::<192>::new(selector("postCompanyGroupMessage(bytes32,bytes)"))
            .push_bytes32(&[0u8; 32])
            .push_u64(64)
            .push_dynamic_bytes_tail(b"Hello Superlexicon boardroom!");
        assert!(mock::transact_as(sarah_id, slx_charter, post_all.as_slice()).is_ok());
        assert_eq!(
            mock::transact_as(stranger_id, slx_charter, post_all.as_slice()),
            Err(ERR_NOT_SUBGROUP_MEMBER)
        );

        // 4. Active consented Director (Sarah) creates `Superlexicon · Developers` subgroup and adds `external_dev_id`!
        let lbl = b"Superlexicon - Developers";
        let mut create_sg = Vec::new();
        create_sg.extend_from_slice(&selector("createCompanySubgroup(bytes32,string,bytes)"));
        create_sg.extend_from_slice(&SUBGROUP_DEVELOPERS);
        let mut w_off1 = [0u8; 32];
        w_off1[24..32].copy_from_slice(&96u64.to_be_bytes());
        create_sg.extend_from_slice(&w_off1);
        let lbl_pad = (lbl.len() + 31) & !31;
        let off2 = 96 + 32 + lbl_pad;
        let mut w_off2 = [0u8; 32];
        w_off2[24..32].copy_from_slice(&(off2 as u64).to_be_bytes());
        create_sg.extend_from_slice(&w_off2);
        let mut lw = [0u8; 32];
        lw[24..32].copy_from_slice(&(lbl.len() as u64).to_be_bytes());
        create_sg.extend_from_slice(&lw);
        let st = create_sg.len();
        create_sg.resize(st + lbl_pad, 0);
        create_sg[st..st + lbl.len()].copy_from_slice(lbl);
        let mut mw = [0u8; 32];
        mw[24..32].copy_from_slice(&20u64.to_be_bytes());
        create_sg.extend_from_slice(&mw);
        let mst = create_sg.len();
        create_sg.resize(mst + 32, 0);
        create_sg[mst..mst + 20].copy_from_slice(&manogaran_id);

        assert_eq!(
            mock::transact_as(stranger_id, slx_charter, &create_sg),
            Err(ERR_NOT_ACTIVE_DIRECTOR)
        );
        assert!(mock::transact_as(sarah_id, slx_charter, &create_sg).is_ok());

        // Manogaran (the other consented Director) adds `external_dev_id` in 1 click
        let add_dev = CallEncoder::<96>::new(selector("addSubgroupMember(bytes32,address)"))
            .push_bytes32(&SUBGROUP_DEVELOPERS)
            .push_address(&external_dev_id);
        assert!(mock::transact_as(manogaran_id, slx_charter, add_dev.as_slice()).is_ok());

        // Both `external_dev_id` (Identity HFS) AND `external_dev_eoa` (owner EOA) pass `isSubgroupAuthorizedActor`!
        for actor in [manogaran_id, manogaran_eoa, sarah_eoa, external_dev_id, external_dev_eoa] {
            let q = CallEncoder::<96>::new(selector("isSubgroupAuthorizedActor(bytes32,address)"))
                .push_bytes32(&SUBGROUP_DEVELOPERS)
                .push_address(&actor);
            assert_eq!(
                mock::transact_as(manogaran_id, slx_charter, q.as_slice()).unwrap()[31],
                1
            );
        }

        // Remove `external_dev_id` revokes access immediately
        let rm_dev = CallEncoder::<96>::new(selector("removeSubgroupMember(bytes32,address)"))
            .push_bytes32(&SUBGROUP_DEVELOPERS)
            .push_address(&external_dev_id);
        assert!(mock::transact_as(sarah_id, slx_charter, rm_dev.as_slice()).is_ok());
        let q_revoked =
            CallEncoder::<96>::new(selector("isSubgroupAuthorizedActor(bytes32,address)"))
                .push_bytes32(&SUBGROUP_DEVELOPERS)
                .push_address(&external_dev_eoa);
        assert_eq!(
            mock::transact_as(manogaran_id, slx_charter, q_revoked.as_slice()).unwrap()[31],
            0
        );
    }

    #[test]
    fn test_zero_addr_ratification_and_execute_as_corporate_identity_gateway() {
        mock::reset();
        let reg_addr = [0x10; 20];
        let charter_addr = [0x20; 20];
        let corp_id = [0x21; 20];
        let share_ledger = [0x30; 20];
        let ext_target = [0x40; 20];
        let founder_persona = [0xA1; 20];
        let dir2_persona = [0xA2; 20];
        let stranger_persona = [0xA9; 20];
        let auth_board = [0xB1; 20];

        mock::register_hps(reg_addr, |cd: &[u8]| -> i32 {
            let sel = [cd[0], cd[1], cd[2], cd[3]];
            if sel == selector("isValidIdentity(address)")
                || sel == selector("isProvisionedOrValidIdentity(address)")
            {
                let mut a = [0u8; 20];
                a.copy_from_slice(&cd[16..36]);
                ret::write_bool(
                    a == [0xA1; 20] || a == [0xA2; 20] || a == [0xA9; 20] || a == [0x21; 20],
                );
                return 0;
            }
            if sel == selector("isValidAuthorizationHps(address)") {
                let mut a = [0u8; 20];
                a.copy_from_slice(&cd[16..36]);
                ret::write_bool(a == [0xB1; 20]);
                return 0;
            }
            ret::write_bool(false);
            0
        });
        mock::register_hps(share_ledger, |cd: &[u8]| -> i32 {
            let sel = [cd[0], cd[1], cd[2], cd[3]];
            if sel == selector("associatedCharter()") {
                ret::write_address(&[0x20; 20]);
                return 0;
            }
            if sel == selector("totalOutstanding()") {
                ret::write_u64_word(1_000_000);
                return 0;
            }
            if sel == selector("balanceOf(address)") {
                let mut a = [0u8; 20];
                a.copy_from_slice(&cd[16..36]);
                ret::write_u64_word(if a == [0xA1; 20] { 1_000_000 } else { 0 });
                return 0;
            }
            0
        });
        mock::register_hps(corp_id, |cd: &[u8]| -> i32 {
            let sel = [cd[0], cd[1], cd[2], cd[3]];
            if sel == selector("corporateCharter()") {
                ret::write_address(&[0x20; 20]);
                return 0;
            }
            // Strict corporate custody: ONLY CorporateCharter (`0x20`) may invoke `corp_id`!
            if context::msg_sender() != [0x20; 20] {
                return -21;
            }
            if sel == selector("execute(address,bytes)") {
                let mut tgt = [0u8; 20];
                tgt.copy_from_slice(&cd[16..36]);
                let len = u64::from_be_bytes(cd[92..100].try_into().unwrap()) as usize;
                let inner = &cd[100..100 + len];
                match call::call_raw(&tgt, inner) {
                    Ok(out) => {
                        ret::write(out);
                        return 0;
                    }
                    Err(e) => return e,
                }
            }
            if sel == selector("executeBatch(bytes)") {
                let len = u64::from_be_bytes(cd[60..68].try_into().unwrap()) as usize;
                let packed = &cd[68..68 + len];
                let cnt = u16::from_be_bytes([packed[0], packed[1]]) as usize;
                let mut pos = 2usize;
                for i in 0..cnt {
                    let mut tgt = [0u8; 20];
                    tgt.copy_from_slice(&packed[pos..pos + 20]);
                    let len = u32::from_be_bytes(packed[pos + 20..pos + 24].try_into().unwrap())
                        as usize;
                    let sub = &packed[pos + 24..pos + 24 + len];
                    pos += 24 + len;
                    match call::call_raw(&tgt, sub) {
                        Ok(out) => {
                            if i + 1 == cnt {
                                ret::write(out);
                            }
                        }
                        Err(e) => return e,
                    }
                }
                return 0;
            }
            ret::write_bool(true);
            0
        });
        mock::register_hps(ext_target, |cd: &[u8]| -> i32 {
            // Records `msg_sender()` + call counter so we verify `msg_sender() == corp_id` and rollback!
            let sel = [cd[0], cd[1], cd[2], cd[3]];
            if sel == [0x99, 0x99, 0x99, 0x99] {
                return -77;
            }
            let c = storage::get_u64(b"cnt") + 1;
            storage::set_u64(b"cnt", c);
            storage::set_address(b"last_sender", &context::msg_sender());
            ret::write_address(&context::msg_sender());
            0
        });
        mock::register_hps(charter_addr, dispatch_calldata);

        // Initialize CorporateCharter with `founder_persona` as sole 100% shareholder & sole director
        let mut roles_blob = Vec::new();
        roles_blob.extend_from_slice(&2u16.to_be_bytes());
        roles_blob.extend_from_slice(&ROLE_DIRECTOR);
        roles_blob.extend_from_slice(&1u16.to_be_bytes());
        roles_blob.extend_from_slice(&founder_persona);
        roles_blob.extend_from_slice(&ROLE_SHAREHOLDER);
        roles_blob.extend_from_slice(&1u16.to_be_bytes());
        roles_blob.extend_from_slice(&founder_persona);

        let sh_spec = PolicySpec::new(100)
            .add_stage(StageSpec::for_role(ROLE_SHAREHOLDER, 75, 50).unwrap())
            .unwrap();
        let board_spec = PolicySpec::new(100)
            .add_stage(StageSpec::for_role(ROLE_DIRECTOR, ROLE_ALL_MEMBERS_WEIGHT, 50).unwrap())
            .unwrap();
        let mut policies_blob = Vec::new();
        let pols = [
            (POLICY_FIRST_SHAREHOLDER_RESOLUTION, &sh_spec),
            (POLICY_SHAREHOLDER_SUPERMAJORITY, &sh_spec),
            (POLICY_SUPER_GOVERNANCE, &sh_spec),
            (POLICY_BOARD_RESOLUTION, &board_spec),
        ];
        policies_blob.extend_from_slice(&(pols.len() as u16).to_be_bytes());
        for (pid, sp) in pols {
            let mut enc = [0u8; 256];
            let n = sp.encode(&mut enc).unwrap();
            policies_blob.extend_from_slice(&[0u8; 20]);
            policies_blob.extend_from_slice(&pid);
            policies_blob.extend_from_slice(&(n as u16).to_be_bytes());
            policies_blob.extend_from_slice(&enc[..n]);
        }

        let ext_restricted_sel = [0xDE, 0xAD, 0xBE, 0xEF];
        let fn_rules = [
            FunctionAuthRule::for_charter(SEL_ACTIVATE_CHARTER, POLICY_FIRST_SHAREHOLDER_RESOLUTION),
            FunctionAuthRule::for_charter(SEL_ADD_DIRECTOR, POLICY_SHAREHOLDER_SUPERMAJORITY),
            FunctionAuthRule::for_target(ext_target, ext_restricted_sel, POLICY_BOARD_RESOLUTION),
        ];
        let mut fn_auths_blob = Vec::new();
        fn_auths_blob.extend_from_slice(&(fn_rules.len() as u16).to_be_bytes());
        for r in &fn_rules {
            fn_auths_blob.extend_from_slice(&r.encode());
        }

        let mut sc_blob = Vec::new();
        sc_blob.extend_from_slice(&1u16.to_be_bytes());
        sc_blob.extend_from_slice(
            &ShareClassSpec {
                ledger: share_ledger,
                votes_per_share: 1,
                conversion_numer: 1,
                conversion_denom: 1,
            }
            .encode(),
        );
        let mods_blob = 0u16.to_be_bytes();

        let mut init_cd = Vec::from(&selector(
            "initializeWithGovernance(address,bytes,bytes,bytes,bytes,bytes)",
        )[..]);
        let mut head = [0u8; 32 * 6];
        head[12..32].copy_from_slice(&reg_addr);
        let mut tail = Vec::new();
        for (i, b) in [
            &roles_blob[..],
            &policies_blob[..],
            &fn_auths_blob[..],
            &sc_blob[..],
            &mods_blob[..],
        ]
        .iter()
        .enumerate()
        {
            let off = (32 * 6 + tail.len()) as u64;
            head[(i + 1) * 32 + 24..(i + 1) * 32 + 32].copy_from_slice(&off.to_be_bytes());
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(b.len() as u64).to_be_bytes());
            tail.extend_from_slice(&lw);
            let pad = (b.len() + 31) & !31;
            let st = tail.len();
            tail.resize(st + pad, 0);
            tail[st..st + b.len()].copy_from_slice(b);
        }
        init_cd.extend_from_slice(&head);
        init_cd.extend_from_slice(&tail);
        mock::transact_as(founder_persona, charter_addr, &init_cd).unwrap();

        // Bind `corp_id` during PENDING_RATIFICATION
        let bind_cd = CallEncoder::<64>::new(selector("bindCorporateIdentity(address)"))
            .push_address(&corp_id);
        mock::transact_as(founder_persona, charter_addr, bind_cd.as_slice()).unwrap();

        // 1. Single-founder 1-tx Charter ratification via `ZERO_ADDR`!
        let act_zero = CallEncoder::<64>::new(SEL_ACTIVATE_CHARTER).push_address(&[0u8; 20]);
        assert!(mock::transact_as(stranger_persona, charter_addr, act_zero.as_slice()).is_err());
        mock::transact_as(founder_persona, charter_addr, act_zero.as_slice()).unwrap();
        assert_eq!(
            mock::transact_as(founder_persona, charter_addr, &selector("isActive()")).unwrap()[31],
            1
        );
        let sha_q = CallEncoder::<64>::new(selector("hasSignedShareholdersAgreement(address)"))
            .push_address(&founder_persona);
        assert_eq!(
            mock::transact_as(founder_persona, charter_addr, sha_q.as_slice()).unwrap()[31],
            1
        );

        // 2. Non-resolution corporate action: `founder_persona -> charter.executeAsCorporateIdentity -> corp_id -> ext_target`
        let build_exec_corp = |tgt: [u8; 20], sub: &[u8], auth: [u8; 20]| -> Vec<u8> {
            let mut out = Vec::from(&selector("executeAsCorporateIdentity(address,bytes,address)")[..]);
            let mut h = [0u8; 96];
            h[12..32].copy_from_slice(&tgt);
            h[56..64].copy_from_slice(&96u64.to_be_bytes());
            h[76..96].copy_from_slice(&auth);
            out.extend_from_slice(&h);
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(sub.len() as u64).to_be_bytes());
            out.extend_from_slice(&lw);
            out.extend_from_slice(sub);
            let pad = (32 - (sub.len() % 32)) % 32;
            out.resize(out.len() + pad, 0);
            out
        };
        let routine_cd = build_exec_corp(ext_target, &[1, 2, 3, 4], [0u8; 20]);
        assert_eq!(
            mock::transact_as(stranger_persona, charter_addr, &routine_cd),
            Err(ERR_NOT_ACTIVE_DIRECTOR)
        );
        let res1 = mock::transact_as(founder_persona, charter_addr, &routine_cd).unwrap();
        assert_eq!(&res1[12..32], &corp_id);

        // 3. Explicit `POLICY_BOARD_RESOLUTION` action succeeds with `ZERO_ADDR` while `directorCount == 1`!
        let restricted_zero = build_exec_corp(ext_target, &ext_restricted_sel, [0u8; 20]);
        let res2 = mock::transact_as(founder_persona, charter_addr, &restricted_zero).unwrap();
        assert_eq!(&res2[12..32], &corp_id);

        // 4. Add 2nd director (`dir2_persona`) via 1-tx `ZERO_ADDR` 100% shareholder supermajority + consent:
        //    now board has 2 directors (`ROLE_ALL_MEMBERS_WEIGHT`), so `ZERO_ADDR` MUST fail until a 2-of-2
        //    Board Resolution `auth_board` is passed!
        let add_d2 = CallEncoder::<96>::new(SEL_ADD_DIRECTOR)
            .push_address(&dir2_persona)
            .push_address(&[0u8; 20]);
        mock::transact_as(founder_persona, charter_addr, add_d2.as_slice()).unwrap();
        mock::transact_as(dir2_persona, charter_addr, &selector("consentToDirectorship()")).unwrap();

        assert!(mock::transact_as(founder_persona, charter_addr, &restricted_zero).is_err());

        // Compute `hashExecuteBatchAsCorporateIdentity` & consume finalized `auth_board`!
        let mut packed = Vec::new();
        packed.extend_from_slice(&1u16.to_be_bytes());
        packed.extend_from_slice(&ext_target);
        packed.extend_from_slice(&4u32.to_be_bytes());
        packed.extend_from_slice(&ext_restricted_sel);

        let mut hash_cd = Vec::from(&selector("hashExecuteBatchAsCorporateIdentity(bytes)")[..]);
        let mut off32 = [0u8; 32];
        off32[31] = 32;
        hash_cd.extend_from_slice(&off32);
        let mut plw = [0u8; 32];
        plw[24..32].copy_from_slice(&(packed.len() as u64).to_be_bytes());
        hash_cd.extend_from_slice(&plw);
        hash_cd.extend_from_slice(&packed);
        let pad_p = (32 - (packed.len() % 32)) % 32;
        hash_cd.resize(hash_cd.len() + pad_p, 0);
        let expected_batch_hash: [u8; 32] = mock::transact_as(founder_persona, charter_addr, &hash_cd)
            .unwrap()
            .try_into()
            .unwrap();

        mock::register_hps(auth_board, |cd: &[u8]| -> i32 {
            let sel = [cd[0], cd[1], cd[2], cd[3]];
            if sel == selector("seedHash(bytes32)") {
                storage::set(b"exp_hash", &cd[4..36]);
                ret::write_bool(true);
                return 0;
            }
            if sel == selector("consume(address,bytes32,bytes32,address)") {
                if context::msg_sender() != [0x20; 20] || storage::get_u64(b"used") == 1 {
                    return -65;
                }
                let exp_h = storage::get_bytes32(b"exp_hash").unwrap_or([0u8; 32]);
                if &cd[16..36] != &[0x20; 20]
                    || &cd[36..68] != &POLICY_BOARD_RESOLUTION
                    || &cd[68..100] != &exp_h
                {
                    return -65;
                }
                storage::set_u64(b"used", 1);
                ret::write_bool(true);
                return 0;
            }
            0
        });
        let seed_cd = CallEncoder::<64>::new(selector("seedHash(bytes32)"))
            .push_bytes32(&expected_batch_hash);
        mock::transact_as(founder_persona, auth_board, seed_cd.as_slice()).unwrap();

        let mut exec_batch_cd =
            Vec::from(&selector("executeBatchAsCorporateIdentity(bytes,address)")[..]);
        let mut bh = [0u8; 64];
        bh[31] = 64;
        bh[44..64].copy_from_slice(&auth_board);
        exec_batch_cd.extend_from_slice(&bh);
        exec_batch_cd.extend_from_slice(&plw);
        exec_batch_cd.extend_from_slice(&packed);
        exec_batch_cd.resize(exec_batch_cd.len() + pad_p, 0);

        let res3 = mock::transact_as(dir2_persona, charter_addr, &exec_batch_cd).unwrap();
        assert_eq!(&res3[12..32], &corp_id);
        // Replay with already-consumed `auth_board` MUST fail!
        assert!(mock::transact_as(dir2_persona, charter_addr, &exec_batch_cd).is_err());
    }
}
