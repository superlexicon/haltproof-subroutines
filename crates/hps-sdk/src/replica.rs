//! Cross-Subnet HFS Replica, Copy/Mirror Flag & Single-Active-Subnet Migration Primitives (`hps_sdk::replica`).
//!
//! Every HFS deployment lives on a specific subnet (`context::chain_id() -> [u8; 16]`), with no
//! privileged "home subnet" — users may deploy to any subnet and copy, mirror, or migrate an HFS
//! across subnets using the same controlling keypair, subject to two invariants:
//!  1. **At Most One Active Subnet (`REPLICA_PRIMARY_ACTIVE = 1`):** Within any `lineage_id`, only
//!     one deployment is active at a time; migrating to another subnet atomically flips the source
//!     deployment to `REPLICA_MIGRATED_OUT (3)` at `migration_epoch + 1`.
//!  2. **Explicit Copy Flags (`REPLICA_MIRROR_COPY = 2`, `REPLICA_CLONE_COPY = 4`):** Any secondary
//!     copy carries an explicit on-chain copy flag and controller signature binding its provenance.

use crate::crypto::{keccak256_host, verify_secp256k1_eoa};
use crate::{context, storage};

pub const REPLICA_UNSET: u8 = 0;
pub const REPLICA_PRIMARY_ACTIVE: u8 = 1;
pub const REPLICA_MIRROR_COPY: u8 = 2;
pub const REPLICA_MIGRATED_OUT: u8 = 3;
pub const REPLICA_CLONE_COPY: u8 = 4;

pub const ERR_HFS_NOT_ACTIVE_REPLICA: i32 = -120;

const KEY_LOCAL_REPLICA_STATE: &[u8] = b"hps:rep:st";

/// Compute the permanent 32-byte `lineage_id` of an original HFS deployment from its birth
/// `(origin_chain_uuid, origin_contract_addr)`.
pub fn compute_genesis_lineage_id(
    origin_chain_uuid: &[u8; 16],
    origin_addr: &[u8; 20],
) -> [u8; 32] {
    let mut pre = [0u8; 19 + 16 + 20];
    pre[0..19].copy_from_slice(b"SLX_HFS_LINEAGE_V1:");
    pre[19..35].copy_from_slice(origin_chain_uuid);
    pre[35..55].copy_from_slice(origin_addr);
    keccak256_host(&pre)
}

/// Extract a 16-byte `ChainUuid` from a right-padded `bytes32` ABI word (`word[0..16]`).
pub fn chain_uuid16_from_word(word: &[u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&word[0..16]);
    out
}

/// Pack a 16-byte `ChainUuid` into a right-padded `bytes32` ABI word (`word[0..16]`).
pub fn word_from_chain_uuid16(uuid16: &[u8; 16]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[0..16].copy_from_slice(uuid16);
    w
}

/// Build the canonical 175-byte preimage for cross-subnet Copy / Mirror / Migration controller
/// attestations (`SLX_HFS_REPLICA_ATTEST_V1:`).
pub fn build_replica_attestation_preimage(
    replica_flag: u8,
    lineage_id: &[u8; 32],
    origin_chain_uuid: &[u8; 16],
    origin_addr: &[u8; 20],
    prev_or_active_chain_uuid: &[u8; 16],
    prev_or_active_addr: &[u8; 20],
    target_chain_uuid: &[u8; 16],
    target_addr: &[u8; 20],
    migration_epoch: u64,
) -> [u8; 175] {
    let mut pre = [0u8; 175];
    pre[0..26].copy_from_slice(b"SLX_HFS_REPLICA_ATTEST_V1:");
    pre[26] = replica_flag;
    pre[27..59].copy_from_slice(lineage_id);
    pre[59..75].copy_from_slice(origin_chain_uuid);
    pre[75..95].copy_from_slice(origin_addr);
    pre[95..111].copy_from_slice(prev_or_active_chain_uuid);
    pre[111..131].copy_from_slice(prev_or_active_addr);
    pre[131..147].copy_from_slice(target_chain_uuid);
    pre[147..167].copy_from_slice(target_addr);
    pre[167..175].copy_from_slice(&migration_epoch.to_be_bytes());
    pre
}

pub fn verify_replica_attestation_sig(
    controller_eoa: &[u8; 20],
    replica_flag: u8,
    lineage_id: &[u8; 32],
    origin_chain_uuid: &[u8; 16],
    origin_addr: &[u8; 20],
    prev_or_active_chain_uuid: &[u8; 16],
    prev_or_active_addr: &[u8; 20],
    target_chain_uuid: &[u8; 16],
    target_addr: &[u8; 20],
    migration_epoch: u64,
    sig_slice: &[u8],
) -> bool {
    if *controller_eoa == [0u8; 20] || sig_slice.len() != 65 {
        return false;
    }
    let pre = build_replica_attestation_preimage(
        replica_flag,
        lineage_id,
        origin_chain_uuid,
        origin_addr,
        prev_or_active_chain_uuid,
        prev_or_active_addr,
        target_chain_uuid,
        target_addr,
        migration_epoch,
    );
    let digest = keccak256_host(&pre);
    let mut sig65 = [0u8; 65];
    sig65.copy_from_slice(sig_slice);
    verify_secp256k1_eoa(controller_eoa, &digest, &sig65)
}

/// Compact 81-byte contract-local replica descriptor stored optionally inside an HFS subroutine:
/// `[flag:1][epoch:8][lineage_id:32][active_chain_uuid:16][active_addr:20][is_copy:1][pad:3]`
#[derive(Clone, Copy)]
pub struct LocalReplicaState {
    pub flag: u8,
    pub is_copy: bool,
    pub migration_epoch: u64,
    pub lineage_id: [u8; 32],
    pub active_chain_uuid: [u8; 16],
    pub active_addr: [u8; 20],
}

impl LocalReplicaState {
    pub const LEN: usize = 81;

    pub fn default_local_active() -> Self {
        let cid = context::chain_id();
        let me = context::self_address();
        Self {
            flag: REPLICA_PRIMARY_ACTIVE,
            is_copy: false,
            migration_epoch: 0,
            lineage_id: compute_genesis_lineage_id(&cid, &me),
            active_chain_uuid: cid,
            active_addr: me,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[0] = self.flag;
        b[1..9].copy_from_slice(&self.migration_epoch.to_be_bytes());
        b[9..41].copy_from_slice(&self.lineage_id);
        b[41..57].copy_from_slice(&self.active_chain_uuid);
        b[57..77].copy_from_slice(&self.active_addr);
        b[77] = u8::from(self.is_copy);
        b
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::LEN || raw[0] == 0 {
            return None;
        }
        let mut ep = [0u8; 8];
        ep.copy_from_slice(&raw[1..9]);
        let mut lid = [0u8; 32];
        lid.copy_from_slice(&raw[9..41]);
        let mut ac = [0u8; 16];
        ac.copy_from_slice(&raw[41..57]);
        let mut aa = [0u8; 20];
        aa.copy_from_slice(&raw[57..77]);
        Some(Self {
            flag: raw[0],
            migration_epoch: u64::from_be_bytes(ep),
            lineage_id: lid,
            active_chain_uuid: ac,
            active_addr: aa,
            is_copy: raw[77] == 1 || raw[0] == REPLICA_MIRROR_COPY || raw[0] == REPLICA_CLONE_COPY,
        })
    }
}

pub fn load_local_replica_state() -> LocalReplicaState {
    let mut buf = [0u8; LocalReplicaState::LEN];
    if let Some(n) = storage::get_into(KEY_LOCAL_REPLICA_STATE, &mut buf) {
        if let Some(st) = LocalReplicaState::decode(&buf[..n.min(LocalReplicaState::LEN)]) {
            return st;
        }
    }
    LocalReplicaState::default_local_active()
}

pub fn save_local_replica_state(st: &LocalReplicaState) {
    storage::set(KEY_LOCAL_REPLICA_STATE, &st.encode());
}

/// Guard for state-mutating HFS entrypoints: reverts with `ERR_HFS_NOT_ACTIVE_REPLICA (-120)` when
/// this deployment is flagged as a `MIRROR_COPY (2)` or `MIGRATED_OUT (3)` tombstone.
/// (`PRIMARY_ACTIVE (1)` and independent `CLONE_COPY (4)` allow mutations.)
pub fn require_writable_replica() -> Result<(), i32> {
    let st = load_local_replica_state();
    if st.flag == REPLICA_MIRROR_COPY || st.flag == REPLICA_MIGRATED_OUT {
        return Err(ERR_HFS_NOT_ACTIVE_REPLICA);
    }
    Ok(())
}
