//! Post-Quantum E2EE Due Diligence Data Room Vault (`diligence-vault`).
//!
//! Replaces static shared `PBKDF2` access codes on presentation/diligence decks with
//! non-transferable, per-`Identity` post-quantum (`ML-KEM-1024 + X25519` / `secp256k1`) grants:
//!  1. **Encrypted Request Inbox:** Any deployed `Identity` contract calls `requestAccess(bytes)`
//!     with its contact/request JSON E2EE-encrypted to `inboxPub` (`ML-KEM-1024 + X25519`), so
//!     on-chain observers never see investor names, firms, or emails in plaintext.
//!  2. **1-Click Per-User Grant & Instant Revocation:** Admins call `grantAccess(viewer, sealedCek, expiresAtUnix)`
//!     wrapping the random 256-bit `AES-256-GCM` deck `CEK` strictly to `viewer`'s `Identity` public key.
//!     `revokeAccess(viewer)` / `rejectRequest(viewer)` immediately wipes `sealedCek` on-chain.
//!  3. **One-Time Self-Wiping Admin Bootstrap:** Supports `claimBootstrapAdmin(sig65, newAdminSeal)`
//!     bound to `(self_address, caller_identity, keccak256(newAdminSeal))`, permanently wiping
//!     the bootstrap ciphertext from storage on first claim.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::crypto::{keccak256_host, verify_secp256k1_eoa};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, storage};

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
const MAX_LIST_LIMIT: u64 = 16;

const META_OUT_CAP: usize = 64 + MAX_INBOX_PUB_LEN + MAX_SEAL_LEN + MAX_SEAL_LEN + MAX_BOOT_CT_LEN;
const LIST_ITEM_MAX: usize = 55 + MAX_REQ_CT_LEN;
const LIST_OUT_CAP: usize = 16 + (MAX_LIST_LIMIT as usize) * LIST_ITEM_MAX;

const KEY_INIT: &[u8] = b"dv:init";
const KEY_CEK_EPOCH: &[u8] = b"dv:epoch";
const KEY_INBOX_PUB: &[u8] = b"dv:inbox_pub";
const KEY_ADMIN_LIST: &[u8] = b"dv:admins";
const KEY_BOOT_VERIFIER: &[u8] = b"dv:boot_ver";
const KEY_BOOT_CT: &[u8] = b"dv:boot_ct";
const KEY_BOOT_CLAIMED: &[u8] = b"dv:boot_done";
const KEY_REQ_TOTAL: &[u8] = b"dv:req_total";

const EV_INITIALIZED: [u8; 32] = event_topic("DiligenceVaultInitialized(address,uint64)");
const EV_ADMIN_ADDED: [u8; 32] = event_topic("DiligenceAdminAdded(address,address)");
const EV_ADMIN_REMOVED: [u8; 32] = event_topic("DiligenceAdminRemoved(address,address)");
const EV_ACCESS_REQUESTED: [u8; 32] = event_topic("DiligenceAccessRequested(address,uint64,uint64)");
const EV_ACCESS_GRANTED: [u8; 32] =
    event_topic("DiligenceAccessGranted(address,address,uint64,uint64)");
const EV_ACCESS_REVOKED: [u8; 32] = event_topic("DiligenceAccessRevoked(address,address,uint64)");

hps_entry! {
    "initialize(address,bytes,bytes,address,bytes)"    => handle_initialize,
    "claimBootstrapAdmin(bytes,bytes)"                 => handle_claim_bootstrap_admin,
    "addAdmin(address,bytes)"                          => handle_add_admin,
    "removeAdmin(address)"                             => handle_remove_admin,
    "requestAccess(bytes)"                             => handle_request_access,
    "grantAccess(address,bytes,uint64)"                => handle_grant_access,
    "revokeAccess(address)"                            => handle_revoke_access,
    "rejectRequest(address)"                           => handle_reject_request,
    "rotateVaultConfig(uint64,bytes,address,bytes)"    => handle_rotate_vault_config,
    "getVaultMeta(address)"                            => handle_get_vault_meta,
    "listRequests(uint64,uint64)"                      => handle_list_requests,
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

fn is_admin(addr: &[u8; 20]) -> bool {
    if *addr == [0u8; 20] {
        return false;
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

fn handle_claim_bootstrap_admin(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    if storage::get_u64(KEY_BOOT_CLAIMED) != 0 {
        return Err(-20);
    }
    let caller = context::msg_sender();
    require_deployed_identity(&caller)?;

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

    upsert_admin_entry(&caller, new_seal)?;
    storage::set_u64(KEY_BOOT_CLAIMED, 1);
    storage::set(KEY_BOOT_CT, &[]);
    storage::set(KEY_BOOT_VERIFIER, &[]);

    events::emit(&[EV_ADMIN_ADDED, addr_topic(&caller), addr_topic(&caller)], &[]);
    ret::write_u64_word(1);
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

    ret::write(&out[..pos]);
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
}
