//! Keyless On-Chain Institutional Registry Sealer & Demo `PUSD` / `[SIM-BOT]` Asset Faucet HFS
//! (`examples/sandbox-faucet/src/main.rs`).
//!
//! Eliminates all browser-side `faucetPriv` / `keeperPriv` keys by acting as an authorized
//! on-chain subroutine delegate on the `[SIM-BOT]` institutional `keeperIdentity` and
//! `faucetIdentity`, enforcing strict per-claim and maximum-balance caps on-chain:
//!  - `sealIdentity(subject, freshAuthHfs)`: Idempotently seals any valid citizen `Identity` HFS
//!    into the institutional `IdentityRegistry` so it can trade across all 16 `dCLOB DEX` markets,
//!    `Storefront`, `WeatherShield`, `TransitDEX`, `World Cup`, and `Quantum 4D`.
//!  - `claimPusd(recipient, requestedUnits, optionalSealAuthHfs)`: Auto-seals `recipient` if
//!    needed and grants up to `+25,000.0000 PUSD` per call (capped at `500,000.0000 PUSD` liquid).
//!  - `claimAsset(assetLedger, recipient, requestedUnits, optionalSealAuthHfs)`: Auto-seals
//!    `recipient` if needed and grants `[SIM-BOT]` demo DEX shares/commodities/futures while
//!    strictly rejecting sovereign `SLX-COMMON` equity on-chain.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::{event_topic, events, hps_entry, ret, selector, storage};

pub const DEFAULT_PUSD_GRANT_UNITS: u64 = 250_000_000; // 25,000.0000 PUSD (4 decimals)
pub const MAX_PUSD_GRANT_UNITS: u64 = 2_500_000_000;   // 250,000.0000 PUSD max per tx
pub const MAX_PUSD_BALANCE_UNITS: u64 = 5_000_000_000; // 500,000.0000 PUSD liquid cap

pub const DEFAULT_ASSET_GRANT_UNITS: u64 = 500;
pub const MAX_ASSET_GRANT_UNITS: u64 = 50_000;
pub const MAX_ASSET_BALANCE_UNITS: u64 = 100_000;

const KEY_INIT: &[u8] = b"sf:init";
const KEY_INST_REG: &[u8] = b"sf:reg";
const KEY_KEEPER_ID: &[u8] = b"sf:keeper";
const KEY_FAUCET_ID: &[u8] = b"sf:faucet";
const KEY_CANON_PUSD: &[u8] = b"sf:pusd";
const KEY_FORBIDDEN_LEDGER: &[u8] = b"sf:forbid";

const EV_SEALED: [u8; 32] = event_topic("SandboxIdentitySealed(address,address)");
const EV_PUSD_GRANTED: [u8; 32] = event_topic("SandboxPusdGranted(address,uint64,uint64)");
const EV_ASSET_GRANTED: [u8; 32] =
    event_topic("SandboxAssetGranted(address,address,uint64,uint64)");

hps_entry! {
    "initialize(address,address,address,address,address)" => handle_initialize,
    "sealIdentity(address,address)"                       => handle_seal_identity,
    "claimPusd(address,uint64,address)"                   => handle_claim_pusd,
    "claimAsset(address,address,uint64,address)"          => handle_claim_asset,
    "config()"                                            => handle_config,
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

fn load_cfg() -> Result<([u8; 20], [u8; 20], [u8; 20], [u8; 20], [u8; 20]), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let reg = storage::get_address(KEY_INST_REG).ok_or(-10)?;
    let keeper = storage::get_address(KEY_KEEPER_ID).ok_or(-10)?;
    let faucet = storage::get_address(KEY_FAUCET_ID).ok_or(-10)?;
    let pusd = storage::get_address(KEY_CANON_PUSD).ok_or(-10)?;
    let forbid = storage::get_address(KEY_FORBIDDEN_LEDGER).unwrap_or([0u8; 20]);
    Ok((reg, keeper, faucet, pusd, forbid))
}

fn query_is_valid_identity(reg: &[u8; 20], subject: &[u8; 20]) -> bool {
    let cd = CallEncoder::<48>::new(const { selector("isValidIdentity(address)") })
        .push_address(subject);
    call::static_call_bool(reg, cd.as_slice()).unwrap_or(false)
}

fn query_is_provisioned_or_valid(reg: &[u8; 20], subject: &[u8; 20]) -> bool {
    let cd =
        CallEncoder::<48>::new(const { selector("isProvisionedOrValidIdentity(address)") })
            .push_address(subject);
    call::static_call_bool(reg, cd.as_slice()).unwrap_or(false)
}

fn query_subject_is_active(subject: &[u8; 20]) -> bool {
    let cd = CallEncoder::<16>::new(const { selector("isActive()") });
    call::static_call_bool(subject, cd.as_slice()).unwrap_or(true)
}

fn query_register_action_hash(
    reg: &[u8; 20],
    subject: &[u8; 20],
    provisioned_only: bool,
) -> Result<[u8; 32], i32> {
    let sel = if provisioned_only {
        const { selector("hashRegisterProvisionedIdentity(address)") }
    } else {
        const { selector("hashRegisterIdentity(address)") }
    };
    let cd = CallEncoder::<48>::new(sel).push_address(subject);
    let raw = call::static_call_raw(reg, cd.as_slice())?;
    if raw.len() < 32 {
        return Err(-30);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw[raw.len() - 32..]);
    Ok(out)
}

fn query_ledger_balance(ledger: &[u8; 20], holder: &[u8; 20]) -> Result<u64, i32> {
    let cd =
        CallEncoder::<48>::new(const { selector("balanceOf(address)") }).push_address(holder);
    call::static_call_u64(ledger, cd.as_slice())
}

fn call_identity_execute(
    identity_addr: &[u8; 20],
    target: &[u8; 20],
    inner_cd: &[u8],
) -> Result<(), i32> {
    let exec_cd = CallEncoder::<384>::new(const { selector("execute(address,bytes)") })
        .push_address(target)
        .push_u64(64)
        .push_dynamic_bytes_tail(inner_cd);
    let _ = call::call_raw(identity_addr, exec_cd.as_slice())?;
    Ok(())
}

fn call_faucet_transfer(
    faucet_id: &[u8; 20],
    ledger: &[u8; 20],
    recipient: &[u8; 20],
    amount: u64,
) -> Result<(), i32> {
    let cd = CallEncoder::<128>::new(const {
        selector("transferBankBalance(address,address,uint64)")
    })
    .push_address(ledger)
    .push_address(recipient)
    .push_u64(amount);
    let ok = call::call_bool(faucet_id, cd.as_slice())?;
    if !ok {
        return Err(-35);
    }
    Ok(())
}

fn ensure_sealed_internal(
    inst_reg: &[u8; 20],
    keeper_id: &[u8; 20],
    subject: &[u8; 20],
    auth_obj: &[u8; 20],
) -> Result<bool, i32> {
    if *subject == [0u8; 20] {
        return Err(-12);
    }
    if query_is_valid_identity(inst_reg, subject) {
        return Ok(false);
    }
    let is_active_now = query_subject_is_active(subject);
    if is_active_now && query_is_provisioned_or_valid(inst_reg, subject) {
        let act_cd = CallEncoder::<48>::new(const { selector("activateClaimedIdentity(address)") })
            .push_address(subject);
        if call::call_bool(inst_reg, act_cd.as_slice()).unwrap_or(false) {
            events::emit(&[EV_SEALED, addr_topic(subject), addr_topic(inst_reg)], &[1u8]);
            return Ok(true);
        }
    }
    if !is_active_now && query_is_provisioned_or_valid(inst_reg, subject) {
        return Ok(false);
    }
    if *auth_obj == [0u8; 20] {
        return Err(-21);
    }
    let provision_only = !is_active_now;
    let action_hash = query_register_action_hash(inst_reg, subject, provision_only)?;

    // 1. Initialize one-time Oracle Authorization on `auth_obj`
    let init_cd = CallEncoder::<192>::new(const {
        selector("initializeOracle(address,address,address,bytes32,uint64)")
    })
    .push_address(inst_reg)
    .push_address(keeper_id)
    .push_address(inst_reg)
    .push_bytes32(&action_hash)
    .push_u64(90);
    call_identity_execute(keeper_id, auth_obj, init_cd.as_slice())?;

    // 2. Approve & finalize `auth_obj`
    let fin_cd = CallEncoder::<16>::new(const { selector("approveAndFinalize()") });
    call_identity_execute(keeper_id, auth_obj, fin_cd.as_slice())?;

    // 3. Seal `subject` into `inst_reg` (`registerProvisionedIdentity` when dormant, else `registerIdentity`)
    let reg_sel = if provision_only {
        const { selector("registerProvisionedIdentity(address,address)") }
    } else {
        const { selector("registerIdentity(address,address)") }
    };
    let reg_cd = CallEncoder::<96>::new(reg_sel)
        .push_address(subject)
        .push_address(auth_obj);
    call_identity_execute(keeper_id, inst_reg, reg_cd.as_slice())?;

    events::emit(&[EV_SEALED, addr_topic(subject), addr_topic(inst_reg)], &[1u8]);
    Ok(true)
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-11);
    }
    let inst_reg = args.address(0).ok_or(-3)?;
    let keeper_id = args.address(1).ok_or(-3)?;
    let faucet_id = args.address(2).ok_or(-3)?;
    let canon_pusd = args.address(3).ok_or(-3)?;
    let forbidden = args.address(4).unwrap_or([0u8; 20]);

    if inst_reg == [0u8; 20]
        || keeper_id == [0u8; 20]
        || faucet_id == [0u8; 20]
        || canon_pusd == [0u8; 20]
    {
        return Err(-12);
    }

    storage::set_u64(KEY_INIT, 1);
    storage::set_address(KEY_INST_REG, &inst_reg);
    storage::set_address(KEY_KEEPER_ID, &keeper_id);
    storage::set_address(KEY_FAUCET_ID, &faucet_id);
    storage::set_address(KEY_CANON_PUSD, &canon_pusd);
    storage::set_address(KEY_FORBIDDEN_LEDGER, &forbidden);
    ret::write_bool(true);
    Ok(())
}

fn handle_seal_identity(args: &CalldataReader) -> Result<(), i32> {
    let (inst_reg, keeper_id, _, _, _) = load_cfg()?;
    let subject = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).unwrap_or([0u8; 20]);
    let _ = ensure_sealed_internal(&inst_reg, &keeper_id, &subject, &auth_obj)?;
    ret::write_bool(true);
    Ok(())
}

fn handle_claim_pusd(args: &CalldataReader) -> Result<(), i32> {
    let (inst_reg, keeper_id, faucet_id, canon_pusd, _) = load_cfg()?;
    let recipient = args.address(0).ok_or(-3)?;
    let req_units = args.u64(1).unwrap_or(0);
    let seal_auth = args.address(2).unwrap_or([0u8; 20]);
    if recipient == [0u8; 20] || recipient == faucet_id {
        return Err(-12);
    }

    let _ = ensure_sealed_internal(&inst_reg, &keeper_id, &recipient, &seal_auth)?;
    let cur_bal = query_ledger_balance(&canon_pusd, &recipient)?;
    if cur_bal >= MAX_PUSD_BALANCE_UNITS {
        ret::write_u64_word(cur_bal);
        return Ok(());
    }

    let desired = if req_units == 0 {
        DEFAULT_PUSD_GRANT_UNITS
    } else {
        req_units.min(MAX_PUSD_GRANT_UNITS)
    };
    let grant = desired.min(MAX_PUSD_BALANCE_UNITS.saturating_sub(cur_bal));
    if grant == 0 {
        ret::write_u64_word(cur_bal);
        return Ok(());
    }

    call_faucet_transfer(&faucet_id, &canon_pusd, &recipient, grant)?;
    let next_bal = cur_bal.saturating_add(grant);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&grant.to_be_bytes());
    ev[8..16].copy_from_slice(&next_bal.to_be_bytes());
    events::emit(&[EV_PUSD_GRANTED, addr_topic(&recipient)], &ev);

    ret::write_u64_word(next_bal);
    Ok(())
}

fn handle_claim_asset(args: &CalldataReader) -> Result<(), i32> {
    let (inst_reg, keeper_id, faucet_id, canon_pusd, forbidden) = load_cfg()?;
    let asset_ledger = args.address(0).ok_or(-3)?;
    let recipient = args.address(1).ok_or(-3)?;
    let req_units = args.u64(2).unwrap_or(0);
    let seal_auth = args.address(3).unwrap_or([0u8; 20]);

    if asset_ledger == [0u8; 20]
        || asset_ledger == canon_pusd
        || (forbidden != [0u8; 20] && asset_ledger == forbidden)
    {
        return Err(-403);
    }
    if recipient == [0u8; 20] || recipient == faucet_id {
        return Err(-12);
    }

    let _ = ensure_sealed_internal(&inst_reg, &keeper_id, &recipient, &seal_auth)?;
    let reserve_bal = query_ledger_balance(&asset_ledger, &faucet_id)?;
    if reserve_bal == 0 {
        return Err(-404);
    }

    let cur_bal = query_ledger_balance(&asset_ledger, &recipient)?;
    if cur_bal >= MAX_ASSET_BALANCE_UNITS {
        ret::write_u64_word(cur_bal);
        return Ok(());
    }

    let desired = if req_units == 0 {
        DEFAULT_ASSET_GRANT_UNITS
    } else {
        req_units.min(MAX_ASSET_GRANT_UNITS)
    };
    let grant = desired
        .min(MAX_ASSET_BALANCE_UNITS.saturating_sub(cur_bal))
        .min(reserve_bal);
    if grant == 0 {
        ret::write_u64_word(cur_bal);
        return Ok(());
    }

    call_faucet_transfer(&faucet_id, &asset_ledger, &recipient, grant)?;
    let next_bal = cur_bal.saturating_add(grant);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&grant.to_be_bytes());
    ev[8..16].copy_from_slice(&next_bal.to_be_bytes());
    events::emit(
        &[EV_ASSET_GRANTED, addr_topic(&asset_ledger), addr_topic(&recipient)],
        &ev,
    );

    ret::write_u64_word(next_bal);
    Ok(())
}

fn handle_config(_args: &CalldataReader) -> Result<(), i32> {
    let (inst_reg, keeper_id, faucet_id, canon_pusd, forbidden) = load_cfg()?;
    let mut out = [0u8; 160];
    out[12..32].copy_from_slice(&inst_reg);
    out[44..64].copy_from_slice(&keeper_id);
    out[76..96].copy_from_slice(&faucet_id);
    out[108..128].copy_from_slice(&canon_pusd);
    out[140..160].copy_from_slice(&forbidden);
    ret::write(&out);
    Ok(())
}
