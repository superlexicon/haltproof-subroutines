//! Cross-Subnet HFS Replica, Copy/Mirror Flag & Single-Active-Subnet Migration Registry (`hfs-replica`).
//!
//! Tracks cross-subnet provenance, explicit Copy/Mirror flags, and single-active-subnet migrations
//! for any Haltproof Subroutine (`HFS`) deployed on this subnet (`context::chain_id()`):
//!  - `REPLICA_PRIMARY_ACTIVE (1)`: The single active deployment for a `lineage_id`.
//!  - `REPLICA_MIRROR_COPY (2)`: Flagged read-only/standby mirror copy (`is_copy = 1`) pointing to
//!    the active `(active_chain_uuid, active_addr)` and attested by `controller_eoa`'s signature.
//!  - `REPLICA_MIGRATED_OUT (3)`: Tombstoned source deployment after migrating active execution to
//!    another subnet at `migration_epoch + 1`.
//!  - `REPLICA_CLONE_COPY (4)`: Flagged independent clone/template copy (`is_copy = 1`) recording
//!    its `(origin_chain_uuid, origin_addr)` provenance.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::replica::{
    chain_uuid16_from_word, compute_genesis_lineage_id, verify_replica_attestation_sig,
    word_from_chain_uuid16, REPLICA_CLONE_COPY, REPLICA_MIGRATED_OUT, REPLICA_MIRROR_COPY,
    REPLICA_PRIMARY_ACTIVE,
};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const WIRE_REC_LEN: usize = 268;
const STORED_REC_LEN: usize = 232;
const MAX_BATCH_ADDRS: usize = 48;
const MAX_LIST_LIMIT: u64 = 32;
const BATCH_OUT_CAP: usize = 4 + MAX_BATCH_ADDRS * WIRE_REC_LEN;
const LIST_OUT_CAP: usize = 10 + (MAX_LIST_LIMIT as usize) * WIRE_REC_LEN;

const KEY_INIT: &[u8] = b"hrep:init";
const KEY_ADMIN: &[u8] = b"hrep:admin";
const KEY_HFS_REGISTRY: &[u8] = b"hrep:hfs_reg";
const KEY_EXPLICIT_TOTAL: &[u8] = b"hrep:total";

const EV_INITIALIZED: [u8; 32] = event_topic("HfsReplicaRegistryInitialized(address,address)");
const EV_REPLICA_UPDATED: [u8; 32] =
    event_topic("HfsReplicaUpdated(bytes32,address,uint64,uint64)");
const EV_MIGRATED_OUT: [u8; 32] =
    event_topic("HfsInstanceMigratedOut(bytes32,address,bytes32,address,uint64)");

hps_entry! {
    "initialize(address,address)"                                                                                  => handle_initialize,
    "rotateAdmin(address)"                                                                                         => handle_rotate_admin,
    "setHfsRegistry(address)"                                                                                      => handle_set_hfs_registry,
    "admin()"                                                                                                      => handle_admin,
    "hfsRegistry()"                                                                                                => handle_hfs_registry,
    "localChainUuid()"                                                                                             => handle_local_chain_uuid,
    "registerPrimary(address,bytes32,address)"                                                                     => handle_register_primary,
    "registerCopy(address,bytes32,uint64,bytes32,bytes32,address,bytes32,address,uint64,address,address,bytes)"    => handle_register_copy,
    "migrateOut(address,bytes32,bytes32,address)"                                                                  => handle_migrate_out,
    "activateMigrationTarget(address,bytes32,bytes32,bytes32,address,bytes32,address,uint64,address,address,bytes)" => handle_activate_migration_target,
    "syncMirrorActivePointer(address,bytes32,address,uint64)"                                                      => handle_sync_mirror_active_pointer,
    "getReplica(address)"                                                                                          => handle_get_replica,
    "getReplicasBatch(bytes)"                                                                                      => handle_get_replicas_batch,
    "getLineageLocalContract(bytes32)"                                                                             => handle_get_lineage_local_contract,
    "listExplicitReplicas(uint64,uint64)"                                                                          => handle_list_explicit_replicas,
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

fn get_admin() -> [u8; 20] {
    storage::get_address(KEY_ADMIN).unwrap_or([0u8; 20])
}

fn get_hfs_reg() -> [u8; 20] {
    storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20])
}

fn require_init() -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-11);
    }
    Ok(())
}

fn require_deployed_contract(addr: &[u8; 20]) -> Result<[u8; 32], i32> {
    if *addr == [0u8; 20] {
        return Err(-15);
    }
    let ch = context::code_hash_of(addr).ok_or(-20)?;
    if ch == [0u8; 32] {
        return Err(-20);
    }
    Ok(ch)
}

fn rec_key(addr: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"hrep:r:").push(addr)
}

fn active_lineage_key(lineage_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"hrep:act:").push(lineage_id)
}

fn any_lineage_key(lineage_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"hrep:lin:").push(lineage_id)
}

fn idx_plus1_key(addr: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"hrep:ix:").push(addr)
}

fn addr_by_idx_key(idx: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"hrep:ad:").push_u64_be(idx)
}

#[derive(Clone, Copy)]
struct StoredReplica {
    replica_flag: u8,
    lineage_id: [u8; 32],
    type_id: [u8; 32],
    migration_epoch: u64,
    updated_block: u64,
    controller_eoa: [u8; 20],
    controller_identity: [u8; 20],
    origin_chain_uuid: [u8; 16],
    origin_addr: [u8; 20],
    active_chain_uuid: [u8; 16],
    active_addr: [u8; 20],
    prev_chain_uuid: [u8; 16],
    prev_addr: [u8; 20],
}

impl StoredReplica {
    fn encode(&self) -> [u8; STORED_REC_LEN] {
        let mut b = [0u8; STORED_REC_LEN];
        b[0] = self.replica_flag;
        b[1..33].copy_from_slice(&self.lineage_id);
        b[33..65].copy_from_slice(&self.type_id);
        b[65..73].copy_from_slice(&self.migration_epoch.to_be_bytes());
        b[73..81].copy_from_slice(&self.updated_block.to_be_bytes());
        b[81..101].copy_from_slice(&self.controller_eoa);
        b[101..121].copy_from_slice(&self.controller_identity);
        b[121..137].copy_from_slice(&self.origin_chain_uuid);
        b[137..157].copy_from_slice(&self.origin_addr);
        b[157..173].copy_from_slice(&self.active_chain_uuid);
        b[173..193].copy_from_slice(&self.active_addr);
        b[193..209].copy_from_slice(&self.prev_chain_uuid);
        b[209..229].copy_from_slice(&self.prev_addr);
        b
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 229 || raw[0] == 0 {
            return None;
        }
        let rd_u64 = |off: usize| -> u64 {
            let mut a = [0u8; 8];
            a.copy_from_slice(&raw[off..off + 8]);
            u64::from_be_bytes(a)
        };
        let mut lid = [0u8; 32];
        lid.copy_from_slice(&raw[1..33]);
        let mut tid = [0u8; 32];
        tid.copy_from_slice(&raw[33..65]);
        let mut ceoa = [0u8; 20];
        ceoa.copy_from_slice(&raw[81..101]);
        let mut cid = [0u8; 20];
        cid.copy_from_slice(&raw[101..121]);
        let mut ocu = [0u8; 16];
        ocu.copy_from_slice(&raw[121..137]);
        let mut oad = [0u8; 20];
        oad.copy_from_slice(&raw[137..157]);
        let mut acu = [0u8; 16];
        acu.copy_from_slice(&raw[157..173]);
        let mut aad = [0u8; 20];
        aad.copy_from_slice(&raw[173..193]);
        let mut pcu = [0u8; 16];
        pcu.copy_from_slice(&raw[193..209]);
        let mut pad = [0u8; 20];
        pad.copy_from_slice(&raw[209..229]);
        Some(Self {
            replica_flag: raw[0],
            lineage_id: lid,
            type_id: tid,
            migration_epoch: rd_u64(65),
            updated_block: rd_u64(73),
            controller_eoa: ceoa,
            controller_identity: cid,
            origin_chain_uuid: ocu,
            origin_addr: oad,
            active_chain_uuid: acu,
            active_addr: aad,
            prev_chain_uuid: pcu,
            prev_addr: pad,
        })
    }
}

fn load_stored_replica(addr: &[u8; 20]) -> Option<StoredReplica> {
    let rk = rec_key(addr);
    let mut buf = [0u8; STORED_REC_LEN];
    let n = storage::get_into(rk.as_slice(), &mut buf)?;
    StoredReplica::decode(&buf[..n.min(STORED_REC_LEN)])
}

fn save_stored_replica(addr: &[u8; 20], rec: &StoredReplica) {
    let rk = rec_key(addr);
    storage::set(rk.as_slice(), &rec.encode());

    let ik = idx_plus1_key(addr);
    if storage::get_u64(ik.as_slice()) == 0 {
        let idx = storage::get_u64(KEY_EXPLICIT_TOTAL);
        storage::set_u64(KEY_EXPLICIT_TOTAL, idx + 1);
        storage::set_u64(ik.as_slice(), idx + 1);
        storage::set_address(addr_by_idx_key(idx).as_slice(), addr);
    }

    let lk = any_lineage_key(&rec.lineage_id);
    storage::set_address(lk.as_slice(), addr);

    let ak = active_lineage_key(&rec.lineage_id);
    if rec.replica_flag == REPLICA_PRIMARY_ACTIVE {
        storage::set_address(ak.as_slice(), addr);
    } else if storage::get_address(ak.as_slice()) == Some(*addr) {
        storage::set(ak.as_slice(), &[]);
    }
}

/// Scans up to 4 pages (128 entries) of `HfsRegistry.getInstancesByType(type_id)` to discover the
/// on-chain `(creator_eoa, creator_identity)` of an already-registered HFS contract.
fn lookup_hfs_registry_creator(
    type_id: &[u8; 32],
    target_addr: &[u8; 20],
) -> Option<([u8; 20], [u8; 20])> {
    let hfs_reg = get_hfs_reg();
    if hfs_reg == [0u8; 20] || *type_id == [0u8; 32] {
        return None;
    }
    let mut page = 0u64;
    while page < 4 {
        let cd = CallEncoder::<128>::new(const { selector("getInstancesByType(bytes32,uint64,uint64)") })
            .push_bytes32(type_id)
            .push_u64(page * 32)
            .push_u64(32);
        let Ok(raw) = call::static_call_raw(&hfs_reg, cd.as_slice()) else {
            break;
        };
        if raw.len() < 16 {
            break;
        }
        let mut tb = [0u8; 8];
        tb.copy_from_slice(&raw[0..8]);
        let total = u64::from_be_bytes(tb);
        let mut rb = [0u8; 8];
        rb.copy_from_slice(&raw[8..16]);
        let returned = u64::from_be_bytes(rb);
        if returned == 0 {
            break;
        }

        let mut pos = 16usize;
        let mut i = 0u64;
        while i < returned && pos + 8 + 109 <= raw.len() {
            pos += 8; // skip entry_idx
            let rec = &raw[pos..];
            let lbl_len = u16::from_be_bytes([rec[105], rec[106]]) as usize;
            let meta_len = u16::from_be_bytes([rec[107], rec[108]]) as usize;
            let rec_total = 109usize.saturating_add(lbl_len).saturating_add(meta_len);
            if pos + rec_total > raw.len() {
                break;
            }
            if &rec[5..25] == target_addr {
                let mut ceoa = [0u8; 20];
                ceoa.copy_from_slice(&rec[57..77]);
                let mut cid = [0u8; 20];
                cid.copy_from_slice(&rec[77..97]);
                return Some((ceoa, cid));
            }
            pos += rec_total;
            i += 1;
        }
        if (page + 1) * 32 >= total {
            break;
        }
        page += 1;
    }
    None
}

fn identity_is_controlled_by(identity_addr: &[u8; 20], eoa: &[u8; 20]) -> bool {
    if *identity_addr == [0u8; 20] || *eoa == [0u8; 20] {
        return false;
    }
    let own_cd = CallEncoder::<16>::new(const { selector("owner()") });
    if let Ok(raw) = call::static_call_raw(identity_addr, own_cd.as_slice()) {
        if raw.len() >= 32 && &raw[12..32] == eoa {
            return true;
        }
    }
    let dev_cd = CallEncoder::<64>::new(const { selector("isOwnerDevice(address)") }).push_address(eoa);
    matches!(call::static_call_bool(identity_addr, dev_cd.as_slice()), Ok(true))
}

fn caller_matches_controller(
    caller: &[u8; 20],
    controller_eoa: &[u8; 20],
    controller_id: &[u8; 20],
) -> bool {
    if *caller == get_admin() {
        return true;
    }
    if *controller_eoa != [0u8; 20] && *caller == *controller_eoa {
        return true;
    }
    if *controller_id != [0u8; 20]
        && (*caller == *controller_id || identity_is_controlled_by(controller_id, caller))
    {
        return true;
    }
    false
}

/// Verifies that `(claimed_eoa, claimed_id)` is the genuine controller of `contract_addr` when no
/// explicit `StoredReplica` exists yet.
fn verify_initial_controller_authority(
    type_id: &[u8; 32],
    contract_addr: &[u8; 20],
    caller: &[u8; 20],
    claimed_eoa: &[u8; 20],
    claimed_id: &[u8; 20],
) -> Result<([u8; 20], [u8; 20]), i32> {
    let admin = get_admin();
    if let Some((reg_eoa, reg_id)) = lookup_hfs_registry_creator(type_id, contract_addr) {
        if *caller != admin && !caller_matches_controller(caller, &reg_eoa, &reg_id) {
            return Err(-12);
        }
        let eff_eoa = if *claimed_eoa != [0u8; 20] && *caller == admin {
            *claimed_eoa
        } else {
            reg_eoa
        };
        let eff_id = if *claimed_id != [0u8; 20] {
            *claimed_id
        } else {
            reg_id
        };
        return Ok((eff_eoa, eff_id));
    }

    // Not yet in `HfsRegistry` (e.g. atomic deploy + replica registration in the same wave):
    if *caller == admin {
        let eff_eoa = if *claimed_eoa != [0u8; 20] {
            *claimed_eoa
        } else {
            *caller
        };
        return Ok((eff_eoa, *claimed_id));
    }

    // Require `claimed_eoa == caller` (or `caller == claimed_id` owned by `claimed_eoa`)
    let eff_eoa = if *claimed_eoa != [0u8; 20] {
        *claimed_eoa
    } else {
        *caller
    };
    if !caller_matches_controller(caller, &eff_eoa, claimed_id) {
        return Err(-12);
    }
    Ok((eff_eoa, *claimed_id))
}

fn encode_wire_record(
    contract_addr: &[u8; 20],
    explicit: bool,
    rec: &StoredReplica,
    out: &mut [u8],
) {
    let local_cid = context::chain_id();
    let is_copy =
        rec.replica_flag == REPLICA_MIRROR_COPY || rec.replica_flag == REPLICA_CLONE_COPY;
    out[0] = u8::from(explicit);
    out[1] = rec.replica_flag;
    out[2] = u8::from(is_copy);
    out[3] = 0;
    out[4..24].copy_from_slice(contract_addr);
    out[24..40].copy_from_slice(&local_cid);
    out[40..72].copy_from_slice(&rec.lineage_id);
    out[72..104].copy_from_slice(&rec.type_id);
    out[104..112].copy_from_slice(&rec.migration_epoch.to_be_bytes());
    out[112..120].copy_from_slice(&rec.updated_block.to_be_bytes());
    out[120..140].copy_from_slice(&rec.controller_eoa);
    out[140..160].copy_from_slice(&rec.controller_identity);
    out[160..176].copy_from_slice(&rec.origin_chain_uuid);
    out[176..196].copy_from_slice(&rec.origin_addr);
    out[196..212].copy_from_slice(&rec.active_chain_uuid);
    out[212..232].copy_from_slice(&rec.active_addr);
    out[232..248].copy_from_slice(&rec.prev_chain_uuid);
    out[248..268].copy_from_slice(&rec.prev_addr);
}

fn default_implicit_record(contract_addr: &[u8; 20]) -> StoredReplica {
    let cid = context::chain_id();
    let deployed = context::code_hash_of(contract_addr)
        .map(|h| h != [0u8; 32])
        .unwrap_or(false);
    StoredReplica {
        replica_flag: if deployed { REPLICA_PRIMARY_ACTIVE } else { 0 },
        lineage_id: if deployed {
            compute_genesis_lineage_id(&cid, contract_addr)
        } else {
            [0u8; 32]
        },
        type_id: [0u8; 32],
        migration_epoch: 0,
        updated_block: 0,
        controller_eoa: [0u8; 20],
        controller_identity: [0u8; 20],
        origin_chain_uuid: if deployed { cid } else { [0u8; 16] },
        origin_addr: if deployed { *contract_addr } else { [0u8; 20] },
        active_chain_uuid: if deployed { cid } else { [0u8; 16] },
        active_addr: if deployed { *contract_addr } else { [0u8; 20] },
        prev_chain_uuid: [0u8; 16],
        prev_addr: [0u8; 20],
    }
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) == 1 {
        return Err(-10);
    }
    let admin = args.address(0).ok_or(-1)?;
    let hfs_reg = args.address(1).unwrap_or([0u8; 20]);
    if admin == [0u8; 20] {
        return Err(-2);
    }
    storage::set_u64(KEY_INIT, 1);
    storage::set_address(KEY_ADMIN, &admin);
    if hfs_reg != [0u8; 20] {
        storage::set_address(KEY_HFS_REGISTRY, &hfs_reg);
    }
    events::emit(
        &[EV_INITIALIZED, addr_topic(&admin), addr_topic(&hfs_reg)],
        &[],
    );
    ret::write_u64_word(1);
    Ok(())
}

fn handle_rotate_admin(args: &CalldataReader) -> Result<(), i32> {
    require_init()?;
    if context::msg_sender() != get_admin() {
        return Err(-12);
    }
    let next = args.address(0).ok_or(-1)?;
    if next == [0u8; 20] {
        return Err(-2);
    }
    storage::set_address(KEY_ADMIN, &next);
    ret::write_u64_word(1);
    Ok(())
}

fn handle_set_hfs_registry(args: &CalldataReader) -> Result<(), i32> {
    require_init()?;
    if context::msg_sender() != get_admin() {
        return Err(-12);
    }
    let hfs_reg = args.address(0).ok_or(-1)?;
    storage::set_address(KEY_HFS_REGISTRY, &hfs_reg);
    ret::write_u64_word(1);
    Ok(())
}

fn handle_admin(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&get_admin());
    Ok(())
}

fn handle_hfs_registry(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&get_hfs_reg());
    Ok(())
}

fn handle_local_chain_uuid(_args: &CalldataReader) -> Result<(), i32> {
    let w = word_from_chain_uuid16(&context::chain_id());
    ret::write_word(&w);
    Ok(())
}

fn handle_register_primary(args: &CalldataReader) -> Result<(), i32> {
    require_init()?;
    let contract_addr = args.address(0).ok_or(-1)?;
    let type_id = args.bytes32(1).ok_or(-1)?;
    let controller_id = args.address(2).unwrap_or([0u8; 20]);
    require_deployed_contract(&contract_addr)?;

    if load_stored_replica(&contract_addr).is_some() {
        return Err(-30); // Already registered
    }

    let caller = context::msg_sender();
    let (eff_eoa, eff_id) = verify_initial_controller_authority(
        &type_id,
        &contract_addr,
        &caller,
        &caller,
        &controller_id,
    )?;

    let local_cid = context::chain_id();
    let lineage_id = compute_genesis_lineage_id(&local_cid, &contract_addr);
    let ak = active_lineage_key(&lineage_id);
    if let Some(existing) = storage::get_address(ak.as_slice()) {
        if existing != [0u8; 20] && existing != contract_addr {
            return Err(-31);
        }
    }

    let rec = StoredReplica {
        replica_flag: REPLICA_PRIMARY_ACTIVE,
        lineage_id,
        type_id,
        migration_epoch: 0,
        updated_block: context::block_number(),
        controller_eoa: eff_eoa,
        controller_identity: eff_id,
        origin_chain_uuid: local_cid,
        origin_addr: contract_addr,
        active_chain_uuid: local_cid,
        active_addr: contract_addr,
        prev_chain_uuid: [0u8; 16],
        prev_addr: [0u8; 20],
    };
    save_stored_replica(&contract_addr, &rec);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&(REPLICA_PRIMARY_ACTIVE as u64).to_be_bytes());
    events::emit(
        &[EV_REPLICA_UPDATED, lineage_id, addr_topic(&contract_addr)],
        &ev,
    );
    ret::write_word(&lineage_id);
    Ok(())
}

/// Registers a deployed contract on this subnet with an explicit Copy flag:
/// `copy_flag == REPLICA_MIRROR_COPY (2)` or `REPLICA_CLONE_COPY (4)`.
fn handle_register_copy(args: &CalldataReader) -> Result<(), i32> {
    require_init()?;
    let contract_addr = args.address(0).ok_or(-1)?;
    let type_id = args.bytes32(1).ok_or(-1)?;
    let copy_flag_u64 = args.u64(2).ok_or(-1)?;
    let lineage_in = args.bytes32(3).ok_or(-1)?;
    let origin_cid = chain_uuid16_from_word(&args.bytes32(4).ok_or(-1)?);
    let origin_addr = args.address(5).ok_or(-1)?;
    let active_cid = chain_uuid16_from_word(&args.bytes32(6).ok_or(-1)?);
    let active_addr = args.address(7).ok_or(-1)?;
    let migration_epoch = args.u64(8).ok_or(-1)?;
    let controller_eoa = args.address(9).ok_or(-1)?;
    let controller_id = args.address(10).unwrap_or([0u8; 20]);
    let sig_bytes = args.dynamic_bytes(11).ok_or(-1)?;

    if copy_flag_u64 != (REPLICA_MIRROR_COPY as u64) && copy_flag_u64 != (REPLICA_CLONE_COPY as u64)
    {
        return Err(-32); // Must carry a special Copy flag!
    }
    let copy_flag = copy_flag_u64 as u8;
    require_deployed_contract(&contract_addr)?;
    if origin_cid == [0u8; 16] || origin_addr == [0u8; 20] {
        return Err(-33);
    }

    let caller = context::msg_sender();
    let admin = get_admin();
    if let Some(existing) = load_stored_replica(&contract_addr) {
        if !caller_matches_controller(&caller, &existing.controller_eoa, &existing.controller_identity)
        {
            return Err(-12);
        }
    } else {
        let _ = verify_initial_controller_authority(
            &type_id,
            &contract_addr,
            &caller,
            &controller_eoa,
            &controller_id,
        )?;
    }

    let local_cid = context::chain_id();
    // Verify controller signature unless called directly by the subnet's trusted HfsReplicaRegistry admin
    if caller != admin {
        if !verify_replica_attestation_sig(
            &controller_eoa,
            copy_flag,
            &lineage_in,
            &origin_cid,
            &origin_addr,
            &active_cid,
            &active_addr,
            &local_cid,
            &contract_addr,
            migration_epoch,
            sig_bytes,
        ) {
            return Err(-34);
        }
    }

    let eff_lineage = if copy_flag == REPLICA_CLONE_COPY {
        compute_genesis_lineage_id(&local_cid, &contract_addr)
    } else if lineage_in != [0u8; 32] {
        lineage_in
    } else {
        compute_genesis_lineage_id(&origin_cid, &origin_addr)
    };

    let (eff_active_cid, eff_active_addr) = if copy_flag == REPLICA_CLONE_COPY {
        (local_cid, contract_addr)
    } else {
        if active_cid == [0u8; 16] || active_addr == [0u8; 20] {
            return Err(-35);
        }
        // A MIRROR_COPY cannot point to itself as the active primary!
        if active_cid == local_cid && active_addr == contract_addr {
            return Err(-35);
        }
        (active_cid, active_addr)
    };

    let rec = StoredReplica {
        replica_flag: copy_flag,
        lineage_id: eff_lineage,
        type_id,
        migration_epoch,
        updated_block: context::block_number(),
        controller_eoa,
        controller_identity: controller_id,
        origin_chain_uuid: origin_cid,
        origin_addr,
        active_chain_uuid: eff_active_cid,
        active_addr: eff_active_addr,
        prev_chain_uuid: origin_cid,
        prev_addr: origin_addr,
    };
    save_stored_replica(&contract_addr, &rec);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&(copy_flag as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&migration_epoch.to_be_bytes());
    events::emit(
        &[EV_REPLICA_UPDATED, eff_lineage, addr_topic(&contract_addr)],
        &ev,
    );
    ret::write_word(&eff_lineage);
    Ok(())
}

/// Atomically tombstones `contract_addr` on the currently active subnet (`REPLICA_MIGRATED_OUT = 3`)
/// and increments `migration_epoch`, forwarding active authority to `(target_chain_uuid, target_addr)`.
fn handle_migrate_out(args: &CalldataReader) -> Result<(), i32> {
    require_init()?;
    let contract_addr = args.address(0).ok_or(-1)?;
    let type_id = args.bytes32(1).unwrap_or([0u8; 32]);
    let target_cid_word = args.bytes32(2).ok_or(-1)?;
    let target_cid = chain_uuid16_from_word(&target_cid_word);
    let target_addr = args.address(3).ok_or(-1)?;

    require_deployed_contract(&contract_addr)?;
    let local_cid = context::chain_id();
    if target_cid == [0u8; 16] || target_addr == [0u8; 20] {
        return Err(-36);
    }
    if target_cid == local_cid && target_addr == contract_addr {
        return Err(-36);
    }

    let caller = context::msg_sender();
    let mut rec = if let Some(existing) = load_stored_replica(&contract_addr) {
        if !caller_matches_controller(&caller, &existing.controller_eoa, &existing.controller_identity)
        {
            return Err(-12);
        }
        existing
    } else {
        let (eff_eoa, eff_id) = verify_initial_controller_authority(
            &type_id,
            &contract_addr,
            &caller,
            &caller,
            &[0u8; 20],
        )?;
        StoredReplica {
            replica_flag: REPLICA_PRIMARY_ACTIVE,
            lineage_id: compute_genesis_lineage_id(&local_cid, &contract_addr),
            type_id,
            migration_epoch: 0,
            updated_block: context::block_number(),
            controller_eoa: eff_eoa,
            controller_identity: eff_id,
            origin_chain_uuid: local_cid,
            origin_addr: contract_addr,
            active_chain_uuid: local_cid,
            active_addr: contract_addr,
            prev_chain_uuid: [0u8; 16],
            prev_addr: [0u8; 20],
        }
    };

    if rec.replica_flag != REPLICA_PRIMARY_ACTIVE {
        return Err(-37); // Only the currently active instance can migrate out!
    }

    let next_epoch = rec.migration_epoch.saturating_add(1);
    rec.replica_flag = REPLICA_MIGRATED_OUT;
    rec.migration_epoch = next_epoch;
    rec.updated_block = context::block_number();
    rec.active_chain_uuid = target_cid;
    rec.active_addr = target_addr;
    save_stored_replica(&contract_addr, &rec);

    let mut ev_data = [0u8; 28];
    ev_data[0..20].copy_from_slice(&target_addr);
    ev_data[20..28].copy_from_slice(&next_epoch.to_be_bytes());
    events::emit(
        &[
            EV_MIGRATED_OUT,
            rec.lineage_id,
            addr_topic(&contract_addr),
            target_cid_word,
        ],
        &ev_data,
    );
    ret::write_u64_word(next_epoch);
    Ok(())
}

/// Activates (or promotes a `MIRROR_COPY` on) the target subnet as `REPLICA_PRIMARY_ACTIVE (1)`
/// at `migration_epoch >= 1` using the controller's signed migration certificate.
fn handle_activate_migration_target(args: &CalldataReader) -> Result<(), i32> {
    require_init()?;
    let contract_addr = args.address(0).ok_or(-1)?;
    let type_id = args.bytes32(1).ok_or(-1)?;
    let lineage_id = args.bytes32(2).ok_or(-1)?;
    let origin_cid = chain_uuid16_from_word(&args.bytes32(3).ok_or(-1)?);
    let origin_addr = args.address(4).ok_or(-1)?;
    let prev_cid = chain_uuid16_from_word(&args.bytes32(5).ok_or(-1)?);
    let prev_addr = args.address(6).ok_or(-1)?;
    let migration_epoch = args.u64(7).ok_or(-1)?;
    let controller_eoa = args.address(8).ok_or(-1)?;
    let controller_id = args.address(9).unwrap_or([0u8; 20]);
    let sig_bytes = args.dynamic_bytes(10).ok_or(-1)?;

    require_deployed_contract(&contract_addr)?;
    let local_cid = context::chain_id();
    if migration_epoch == 0 || lineage_id == [0u8; 32] || prev_cid == [0u8; 16] || prev_addr == [0u8; 20]
    {
        return Err(-38);
    }

    let caller = context::msg_sender();
    if let Some(existing) = load_stored_replica(&contract_addr) {
        if !caller_matches_controller(&caller, &existing.controller_eoa, &existing.controller_identity)
        {
            return Err(-12);
        }
        if migration_epoch <= existing.migration_epoch && existing.replica_flag == REPLICA_PRIMARY_ACTIVE {
            return Err(-39);
        }
    } else {
        let _ = verify_initial_controller_authority(
            &type_id,
            &contract_addr,
            &caller,
            &controller_eoa,
            &controller_id,
        )?;
    }

    if caller != get_admin() {
        if !verify_replica_attestation_sig(
            &controller_eoa,
            REPLICA_PRIMARY_ACTIVE,
            &lineage_id,
            &origin_cid,
            &origin_addr,
            &prev_cid,
            &prev_addr,
            &local_cid,
            &contract_addr,
            migration_epoch,
            sig_bytes,
        ) {
            return Err(-34);
        }
    }

    // Enforce single active instance per `lineage_id` on this subnet
    let ak = active_lineage_key(&lineage_id);
    if let Some(other_active) = storage::get_address(ak.as_slice()) {
        if other_active != [0u8; 20] && other_active != contract_addr {
            return Err(-31);
        }
    }

    let rec = StoredReplica {
        replica_flag: REPLICA_PRIMARY_ACTIVE,
        lineage_id,
        type_id,
        migration_epoch,
        updated_block: context::block_number(),
        controller_eoa,
        controller_identity: controller_id,
        origin_chain_uuid: origin_cid,
        origin_addr,
        active_chain_uuid: local_cid,
        active_addr: contract_addr,
        prev_chain_uuid: prev_cid,
        prev_addr: prev_addr,
    };
    save_stored_replica(&contract_addr, &rec);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&(REPLICA_PRIMARY_ACTIVE as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&migration_epoch.to_be_bytes());
    events::emit(
        &[EV_REPLICA_UPDATED, lineage_id, addr_topic(&contract_addr)],
        &ev,
    );
    ret::write_u64_word(migration_epoch);
    Ok(())
}

fn handle_sync_mirror_active_pointer(args: &CalldataReader) -> Result<(), i32> {
    require_init()?;
    let contract_addr = args.address(0).ok_or(-1)?;
    let next_active_cid = chain_uuid16_from_word(&args.bytes32(1).ok_or(-1)?);
    let next_active_addr = args.address(2).ok_or(-1)?;
    let next_epoch = args.u64(3).ok_or(-1)?;

    let mut rec = load_stored_replica(&contract_addr).ok_or(-40)?;
    let caller = context::msg_sender();
    if !caller_matches_controller(&caller, &rec.controller_eoa, &rec.controller_identity) {
        return Err(-12);
    }
    if rec.replica_flag != REPLICA_MIRROR_COPY && rec.replica_flag != REPLICA_MIGRATED_OUT {
        return Err(-41);
    }
    rec.active_chain_uuid = next_active_cid;
    rec.active_addr = next_active_addr;
    rec.migration_epoch = next_epoch;
    rec.updated_block = context::block_number();
    save_stored_replica(&contract_addr, &rec);
    ret::write_u64_word(1);
    Ok(())
}

fn handle_get_replica(args: &CalldataReader) -> Result<(), i32> {
    let addr = args.address(0).ok_or(-1)?;
    let mut out = [0u8; WIRE_REC_LEN];
    if let Some(rec) = load_stored_replica(&addr) {
        encode_wire_record(&addr, true, &rec, &mut out);
    } else {
        let imp = default_implicit_record(&addr);
        encode_wire_record(&addr, false, &imp, &mut out);
    }
    ret::write(&out);
    Ok(())
}

fn handle_get_replicas_batch(args: &CalldataReader) -> Result<(), i32> {
    let packed = args.dynamic_bytes(0).ok_or(-1)?;
    let count = (packed.len() / 20).min(MAX_BATCH_ADDRS);
    let mut out = [0u8; BATCH_OUT_CAP];
    out[0..4].copy_from_slice(&(count as u32).to_be_bytes());
    let mut pos = 4usize;
    let mut i = 0usize;
    while i < count {
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&packed[i * 20..(i + 1) * 20]);
        if let Some(rec) = load_stored_replica(&addr) {
            encode_wire_record(&addr, true, &rec, &mut out[pos..pos + WIRE_REC_LEN]);
        } else {
            let imp = default_implicit_record(&addr);
            encode_wire_record(&addr, false, &imp, &mut out[pos..pos + WIRE_REC_LEN]);
        }
        pos += WIRE_REC_LEN;
        i += 1;
    }
    ret::write(&out[..pos]);
    Ok(())
}

fn handle_get_lineage_local_contract(args: &CalldataReader) -> Result<(), i32> {
    let lineage_id = args.bytes32(0).ok_or(-1)?;
    let ak = active_lineage_key(&lineage_id);
    if let Some(act) = storage::get_address(ak.as_slice()) {
        if act != [0u8; 20] {
            ret::write_address(&act);
            return Ok(());
        }
    }
    let lk = any_lineage_key(&lineage_id);
    let any = storage::get_address(lk.as_slice()).unwrap_or([0u8; 20]);
    ret::write_address(&any);
    Ok(())
}

fn handle_list_explicit_replicas(args: &CalldataReader) -> Result<(), i32> {
    let offset = args.u64(0).unwrap_or(0);
    let limit = args.u64(1).unwrap_or(MAX_LIST_LIMIT).min(MAX_LIST_LIMIT);
    let total = storage::get_u64(KEY_EXPLICIT_TOTAL);

    let mut out = [0u8; LIST_OUT_CAP];
    out[0..8].copy_from_slice(&total.to_be_bytes());
    let mut pos = 10usize;
    let mut returned = 0u16;

    let mut i = 0u64;
    while i < limit && offset.saturating_add(i) < total {
        let idx = offset + i;
        if let Some(addr) = storage::get_address(addr_by_idx_key(idx).as_slice()) {
            if let Some(rec) = load_stored_replica(&addr) {
                encode_wire_record(&addr, true, &rec, &mut out[pos..pos + WIRE_REC_LEN]);
                pos += WIRE_REC_LEN;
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
    use hps_sdk::crypto::keccak256_host;
    use hps_sdk::pq::slx_crypto::sovereign::{secp_eoa20_from_priv32, secp_sign_recoverable65};
    use hps_sdk::replica::build_replica_attestation_preimage;
    use hps_sdk::{mock, selector};

    #[test]
    fn mirror_copy_flag_and_single_active_subnet_migration_lifecycle() {
        mock::reset();
        let chain_s1 = [0x11u8; 16];
        let chain_s2 = [0x22u8; 16];
        let rep_reg = [0x50u8; 20];
        let admin = [0xAAu8; 20];

        let ctrl_priv = keccak256_host(b"UNIFIED_MULTI_SUBNET_USER_KEY");
        let ctrl_eoa = secp_eoa20_from_priv32(&ctrl_priv).unwrap();
        let stranger_eoa = [0xEEu8; 20];

        let s1_hfs = [0x71u8; 20];
        let s2_mirror_hfs = [0x72u8; 20];
        let type_id = keccak256_host(b"DILIGENCE_VAULT");

        mock::register_hps(rep_reg, dispatch_calldata);
        mock::register_hps_with_code_hash(s1_hfs, [0x99; 32], |_| 0);
        mock::register_hps_with_code_hash(s2_mirror_hfs, [0x99; 32], |_| 0);

        // --- SUBNET 1: Initialize & register primary HFS ---
        mock::set_chain_id(chain_s1);
        mock::set_block_number(10);
        let init_cd = CallEncoder::<96>::new(selector("initialize(address,address)"))
            .push_address(&admin)
            .push_address(&[0u8; 20]);
        mock::transact_as(admin, rep_reg, init_cd.as_slice()).unwrap();

        let reg_p_cd = CallEncoder::<128>::new(selector("registerPrimary(address,bytes32,address)"))
            .push_address(&s1_hfs)
            .push_bytes32(&type_id)
            .push_address(&[0u8; 20]);
        let lin_ret = mock::transact_as(ctrl_eoa, rep_reg, reg_p_cd.as_slice()).unwrap();
        let mut lineage_id = [0u8; 32];
        lineage_id.copy_from_slice(&lin_ret);
        assert_eq!(lineage_id, compute_genesis_lineage_id(&chain_s1, &s1_hfs));

        // Verify `getReplica(s1_hfs)` reports PRIMARY_ACTIVE (1), is_copy == 0
        let get_s1 = mock::transact_static_as(
            [0; 20],
            rep_reg,
            CallEncoder::<64>::new(selector("getReplica(address)"))
                .push_address(&s1_hfs)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(get_s1[0], 1); // explicit
        assert_eq!(get_s1[1], REPLICA_PRIMARY_ACTIVE);
        assert_eq!(get_s1[2], 0); // not a copy

        // --- SUBNET 2: Register Mirror Copy (`REPLICA_MIRROR_COPY = 2`) signed by SAME `ctrl_priv` ---
        mock::set_chain_id(chain_s2);
        let pre_mirror = build_replica_attestation_preimage(
            REPLICA_MIRROR_COPY,
            &lineage_id,
            &chain_s1,
            &s1_hfs,
            &chain_s1,
            &s1_hfs,
            &chain_s2,
            &s2_mirror_hfs,
            0,
        );
        let sig_mirror = secp_sign_recoverable65(&ctrl_priv, &keccak256_host(&pre_mirror)).unwrap();

        let build_reg_copy_cd = |flag: u64, eoa: [u8; 20], sig: &[u8]| -> Vec<u8> {
            let mut cd = Vec::from(
                &selector("registerCopy(address,bytes32,uint64,bytes32,bytes32,address,bytes32,address,uint64,address,address,bytes)")[..],
            );
            let push_addr = |a: &[u8; 20], dst: &mut Vec<u8>| {
                let mut w = [0u8; 32];
                w[12..32].copy_from_slice(a);
                dst.extend_from_slice(&w);
            };
            let push_u64 = |v: u64, dst: &mut Vec<u8>| {
                let mut w = [0u8; 32];
                w[24..32].copy_from_slice(&v.to_be_bytes());
                dst.extend_from_slice(&w);
            };
            push_addr(&s2_mirror_hfs, &mut cd);
            cd.extend_from_slice(&type_id);
            push_u64(flag, &mut cd);
            cd.extend_from_slice(&lineage_id);
            cd.extend_from_slice(&word_from_chain_uuid16(&chain_s1));
            push_addr(&s1_hfs, &mut cd);
            cd.extend_from_slice(&word_from_chain_uuid16(&chain_s1));
            push_addr(&s1_hfs, &mut cd);
            push_u64(0, &mut cd);
            push_addr(&eoa, &mut cd);
            push_addr(&[0u8; 20], &mut cd);
            push_u64(12 * 32, &mut cd); // offset to dynamic sig
            push_u64(sig.len() as u64, &mut cd);
            cd.extend_from_slice(sig);
            let pad = (32 - (sig.len() % 32)) % 32;
            cd.resize(cd.len() + pad, 0);
            cd
        };

        // Cannot register a copy with PRIMARY_ACTIVE flag (must be MIRROR_COPY or CLONE_COPY)!
        assert_eq!(
            mock::transact_as(
                ctrl_eoa,
                rep_reg,
                &build_reg_copy_cd(REPLICA_PRIMARY_ACTIVE as u64, ctrl_eoa, &sig_mirror)
            ),
            Err(-32)
        );
        // Stranger cannot register mirror claiming `stranger_eoa` with `ctrl_priv`'s signature!
        assert_eq!(
            mock::transact_as(
                stranger_eoa,
                rep_reg,
                &build_reg_copy_cd(REPLICA_MIRROR_COPY as u64, stranger_eoa, &sig_mirror)
            ),
            Err(-34)
        );

        // Legitimate controller registers `s2_mirror_hfs` as `REPLICA_MIRROR_COPY (2)`
        mock::transact_as(
            ctrl_eoa,
            rep_reg,
            &build_reg_copy_cd(REPLICA_MIRROR_COPY as u64, ctrl_eoa, &sig_mirror),
        )
        .unwrap();

        let get_s2 = mock::transact_static_as(
            [0; 20],
            rep_reg,
            CallEncoder::<64>::new(selector("getReplica(address)"))
                .push_address(&s2_mirror_hfs)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(get_s2[1], REPLICA_MIRROR_COPY);
        assert_eq!(get_s2[2], 1); // is_copy == true!
        assert_eq!(&get_s2[196..212], &chain_s1); // active_chain_uuid == Subnet 1

        // --- MIGRATE ACTIVE SUBNET FROM SUBNET 1 -> SUBNET 2 ---
        mock::set_chain_id(chain_s1);
        let mig_out_cd = CallEncoder::<160>::new(selector("migrateOut(address,bytes32,bytes32,address)"))
            .push_address(&s1_hfs)
            .push_bytes32(&type_id)
            .push_bytes32(&word_from_chain_uuid16(&chain_s2))
            .push_address(&s2_mirror_hfs);
        // Stranger cannot migrate out!
        assert_eq!(
            mock::transact_as(stranger_eoa, rep_reg, mig_out_cd.as_slice()),
            Err(-12)
        );
        let ep_ret = mock::transact_as(ctrl_eoa, rep_reg, mig_out_cd.as_slice()).unwrap();
        assert_eq!(ep_ret[31], 1); // migration_epoch == 1

        // Subnet 1 instance is now `REPLICA_MIGRATED_OUT (3)` pointing to Subnet 2!
        let get_s1_after = mock::transact_static_as(
            [0; 20],
            rep_reg,
            CallEncoder::<64>::new(selector("getReplica(address)"))
                .push_address(&s1_hfs)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(get_s1_after[1], REPLICA_MIGRATED_OUT);
        assert_eq!(&get_s1_after[196..212], &chain_s2);
        assert_eq!(&get_s1_after[212..232], &s2_mirror_hfs);

        // Promote `s2_mirror_hfs` on Subnet 2 to `REPLICA_PRIMARY_ACTIVE (1)` at epoch 1!
        mock::set_chain_id(chain_s2);
        let pre_prom = build_replica_attestation_preimage(
            REPLICA_PRIMARY_ACTIVE,
            &lineage_id,
            &chain_s1,
            &s1_hfs,
            &chain_s1,
            &s1_hfs,
            &chain_s2,
            &s2_mirror_hfs,
            1,
        );
        let sig_prom = secp_sign_recoverable65(&ctrl_priv, &keccak256_host(&pre_prom)).unwrap();

        let mut act_cd = Vec::from(
            &selector("activateMigrationTarget(address,bytes32,bytes32,bytes32,address,bytes32,address,uint64,address,address,bytes)")[..],
        );
        let push_addr = |a: &[u8; 20], dst: &mut Vec<u8>| {
            let mut w = [0u8; 32];
            w[12..32].copy_from_slice(a);
            dst.extend_from_slice(&w);
        };
        let push_u64 = |v: u64, dst: &mut Vec<u8>| {
            let mut w = [0u8; 32];
            w[24..32].copy_from_slice(&v.to_be_bytes());
            dst.extend_from_slice(&w);
        };
        push_addr(&s2_mirror_hfs, &mut act_cd);
        act_cd.extend_from_slice(&type_id);
        act_cd.extend_from_slice(&lineage_id);
        act_cd.extend_from_slice(&word_from_chain_uuid16(&chain_s1));
        push_addr(&s1_hfs, &mut act_cd);
        act_cd.extend_from_slice(&word_from_chain_uuid16(&chain_s1));
        push_addr(&s1_hfs, &mut act_cd);
        push_u64(1, &mut act_cd);
        push_addr(&ctrl_eoa, &mut act_cd);
        push_addr(&[0u8; 20], &mut act_cd);
        push_u64(11 * 32, &mut act_cd);
        push_u64(sig_prom.len() as u64, &mut act_cd);
        act_cd.extend_from_slice(&sig_prom);
        act_cd.resize(act_cd.len() + 31, 0);

        mock::transact_as(ctrl_eoa, rep_reg, &act_cd).unwrap();

        let get_s2_after = mock::transact_static_as(
            [0; 20],
            rep_reg,
            CallEncoder::<64>::new(selector("getReplica(address)"))
                .push_address(&s2_mirror_hfs)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(get_s2_after[1], REPLICA_PRIMARY_ACTIVE);
        assert_eq!(get_s2_after[2], 0); // No longer a passive copy — now the sole active primary!
        assert_eq!(get_s2_after[111], 1); // migration_epoch == 1
    }
}
