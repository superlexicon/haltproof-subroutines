//! Canonical `#![no_std]` **Exchange Circuit Breaker** engine shared across Haltproof CLOB venues:
//! - [`dex-clob`] (Spot Equity, Commodity, FX & Compute Central Limit Orderbooks)
//! - [`betting-exchange`] (Binary Event & Live Soccer `LexiWorldCup` Central Limit Orderbooks)
//!
//! ### Core Safety & Market-Microstructure Invariants
//! 1. **Bounded $O(1)$ Storage**: Every circuit breaker instance serializes to a fixed `64`-byte
//!    record (`CB_STORAGE_BYTES = 64`) in `CF_CONTRACT_STORAGE` and emits structured audit history
//!    (`CircuitBreakerTripped`, `CircuitBreakerResumed`, `CircuitBreakerConfigured`) to `CF_LOG_INDEX`.
//! 2. **Dual Trigger Architecture**:
//!    - **Automatic LULD Volatility / Crash Band** (`check_price_band`): Trips *before* a batch
//!      clearing print $P^*$ outside $[P_{\text{ref}}(1 - \Delta_{\text{down}}),\; P_{\text{ref}}(1 + \Delta_{\text{up}})]$
//!      executes, preventing flash crashes and fat-finger sweeps from printing.
//!    - **Automatic External Event / Match Shock** (`trip_external_shock`): Trips immediately on
//!      domain shocks such as Soccer **Goals**, **Red Cards**, **Penalties**, or **Oracle Jumps**,
//!      paired with pre-shock resting-order protection.
//!    - **Authorized Governance / Operator Emergency Halt & Resume** (`trip_manual`, `resume`).
//! 3. **Zero Trapped Funds**: While `is_halted(current_block)` is `true`, new order intake and
//!    cohort matching are suspended (`ERR_CIRCUIT_BREAKER_ACTIVE`), while `cancelOrder()` MUST
//!    remain 100% open so makers and traders can withdraw escrowed assets at any time.

use crate::{event_topic, events, storage};

/// Canonical error code returned when order placement is attempted while a circuit breaker is tripped.
pub const ERR_CIRCUIT_BREAKER_ACTIVE: i32 = -42;

/// Fixed persistent storage footprint (`64` bytes).
pub const CB_STORAGE_BYTES: usize = 64;
/// Fixed ABI view payload footprint (`72` bytes) returned by `getCircuitBreakerStatus` / `getMarketCircuitBreaker`.
pub const CB_VIEW_BYTES: usize = 72;

const CB_WIRE_VERSION: u8 = 1;

pub const CB_REASON_NONE: u8 = 0;
pub const CB_REASON_PRICE_CRASH_DOWN: u8 = 1;
pub const CB_REASON_PRICE_SPIKE_UP: u8 = 2;
pub const CB_REASON_GOVERNANCE_EMERGENCY: u8 = 3;
pub const CB_REASON_MATCH_GOAL: u8 = 4;
pub const CB_REASON_MATCH_RED_CARD: u8 = 5;
pub const CB_REASON_MATCH_PENALTY: u8 = 6;
pub const CB_REASON_ORACLE_JUMP: u8 = 7;

pub const EV_CIRCUIT_BREAKER_TRIPPED: [u8; 32] =
    event_topic("CircuitBreakerTripped(bytes32,uint8,uint64,uint64,uint64,uint64)");
pub const EV_CIRCUIT_BREAKER_RESUMED: [u8; 32] =
    event_topic("CircuitBreakerResumed(bytes32,address,uint64,uint64)");
pub const EV_CIRCUIT_BREAKER_CONFIGURED: [u8; 32] =
    event_topic("CircuitBreakerConfigured(bytes32,uint16,uint16,uint32,bool)");

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CircuitBreakerState {
    pub enabled: bool,
    pub manual_halt: bool,
    pub last_reason: u8,
    /// Maximum single-batch downward drop in basis points (`10_000 = 100%`, `0 = disabled`).
    pub max_drop_bps: u16,
    /// Maximum single-batch upward spike in basis points (`10_000 = 100%`, `0 = disabled`).
    pub max_spike_bps: u16,
    /// Automatic suspension duration in blocks when an LULD or shock breaker trips.
    pub cooldown_blocks: u32,
    /// Cumulative number of times this circuit breaker has tripped.
    pub trip_count: u32,
    pub last_trip_block: u64,
    pub halt_until_block: u64,
    /// Rolling anchor clearing price / probability (`P_ref`) against which LULD bands are measured.
    pub reference_price: u64,
    /// Candidate clearing price or shock marker that triggered the most recent halt.
    pub last_trigger_price: u64,
    /// Count of out-of-band or pre-shock orders auto-cancelled on the most recent trip.
    pub last_swept_orders: u64,
    /// Highest external shock block already processed (prevents re-tripping on the same Goal/Red Card).
    pub last_external_shock_block: u64,
}

impl CircuitBreakerState {
    /// Default institutional LULD configuration for Spot / Equity / Commodity `dex-clob` orderbooks:
    /// `-20.00%` crash band, `+35.00%` spike band, `4`-block cooling-off halt.
    pub const fn default_dex() -> Self {
        Self {
            enabled: true,
            manual_halt: false,
            last_reason: CB_REASON_NONE,
            max_drop_bps: 2_000,
            max_spike_bps: 3_500,
            cooldown_blocks: 4,
            trip_count: 0,
            last_trip_block: 0,
            halt_until_block: 0,
            reference_price: 0,
            last_trigger_price: 0,
            last_swept_orders: 0,
            last_external_shock_block: 0,
        }
    }

    /// Default configuration for `betting-exchange` Binary Event & Live Soccer CLOB markets:
    /// `Goal` / `Red Card` / `Penalty` / `Oracle Jump` shock circuit breaker enabled by default with
    /// `2`-block cooling-off suspension (optional LULD bps bands configurable per market).
    pub const fn default_betting() -> Self {
        Self {
            enabled: true,
            manual_halt: false,
            last_reason: CB_REASON_NONE,
            max_drop_bps: 0,
            max_spike_bps: 0,
            cooldown_blocks: 2,
            trip_count: 0,
            last_trip_block: 0,
            halt_until_block: 0,
            reference_price: 0,
            last_trigger_price: 0,
            last_swept_orders: 0,
            last_external_shock_block: 0,
        }
    }

    /// Global exchange-wide emergency breaker default (manual / operator triggered; price band off).
    pub const fn default_global_guard() -> Self {
        Self {
            enabled: true,
            manual_halt: false,
            last_reason: CB_REASON_NONE,
            max_drop_bps: 0,
            max_spike_bps: 0,
            cooldown_blocks: 4,
            trip_count: 0,
            last_trip_block: 0,
            halt_until_block: 0,
            reference_price: 0,
            last_trigger_price: 0,
            last_swept_orders: 0,
            last_external_shock_block: 0,
        }
    }

    #[inline]
    pub fn is_halted(&self, current_block: u64) -> bool {
        self.manual_halt || current_block < self.halt_until_block
    }

    #[inline]
    pub fn remaining_halt_blocks(&self, current_block: u64) -> u64 {
        if self.manual_halt {
            if self.halt_until_block == u64::MAX {
                u64::MAX
            } else {
                self.halt_until_block.saturating_sub(current_block)
            }
        } else {
            self.halt_until_block.saturating_sub(current_block)
        }
    }

    /// Compute the active `[lower_bound, upper_bound]` LULD price band around `self.reference_price`.
    /// Returns `None` if automatic price bands are disabled or `reference_price == 0`.
    pub fn price_band_bounds(&self) -> Option<(u64, u64)> {
        if !self.enabled || self.reference_price == 0 {
            return None;
        }
        if self.max_drop_bps == 0 && self.max_spike_bps == 0 {
            return None;
        }
        let lower = if self.max_drop_bps > 0 && self.max_drop_bps < 10_000 {
            let keep = (10_000u64 - self.max_drop_bps as u64) as u128;
            (((self.reference_price as u128) * keep) / 10_000u128).max(1) as u64
        } else {
            0
        };
        let upper = if self.max_spike_bps > 0 {
            let mult = (10_000u64 + self.max_spike_bps as u64) as u128;
            let raw_up = ((self.reference_price as u128) * mult).div_ceil(10_000u128);
            if raw_up > u64::MAX as u128 {
                u64::MAX
            } else {
                raw_up as u64
            }
        } else {
            u64::MAX
        };
        Some((lower, upper))
    }

    /// Evaluate whether `candidate_price` breaches the LULD crash/spike band around `reference_price`.
    /// Returns `Some((reason_code, lower_bound, upper_bound))` if breached, or `None` if healthy.
    pub fn check_price_band(&self, candidate_price: u64) -> Option<(u8, u64, u64)> {
        if candidate_price == 0 {
            return None;
        }
        let (lower, upper) = self.price_band_bounds()?;
        if lower > 0 && candidate_price < lower {
            return Some((CB_REASON_PRICE_CRASH_DOWN, lower, upper));
        }
        if upper < u64::MAX && candidate_price > upper {
            return Some((CB_REASON_PRICE_SPIKE_UP, lower, upper));
        }
        None
    }

    #[inline]
    pub fn update_reference(&mut self, clearing_price: u64) {
        if clearing_price > 0 {
            self.reference_price = clearing_price;
        }
    }

    /// Trip the circuit breaker automatically (LULD crash/spike or Match/Oracle shock) for
    /// `duration_blocks` (defaults to `self.cooldown_blocks.max(1)` when `override_blocks == 0`)
    /// and emit `CircuitBreakerTripped`.
    pub fn trip_auto(
        &mut self,
        scope_id: [u8; 32],
        current_block: u64,
        reason: u8,
        ref_val: u64,
        trigger_val: u64,
        swept_orders: u64,
        override_blocks: u64,
    ) {
        let dur = if override_blocks > 0 {
            override_blocks
        } else {
            (self.cooldown_blocks.max(1)) as u64
        };
        let until = current_block.saturating_add(dur);
        if until > self.halt_until_block {
            self.halt_until_block = until;
        }
        self.last_reason = reason;
        self.last_trip_block = current_block;
        self.last_trigger_price = trigger_val;
        self.last_swept_orders = swept_orders;
        self.trip_count = self.trip_count.saturating_add(1);

        self.emit_tripped(scope_id, reason, current_block, self.halt_until_block, ref_val, trigger_val);
    }

    /// Trip the circuit breaker via authorized Governance / Operator action.
    /// If `cooldown_blocks == 0`, engages an indefinite manual halt (`manual_halt = true`) until
    /// `resume()` is called; otherwise halts until `current_block + cooldown_blocks`.
    pub fn trip_manual(
        &mut self,
        scope_id: [u8; 32],
        current_block: u64,
        cooldown_blocks: u64,
        reason: u8,
    ) {
        let eff_reason = if reason == CB_REASON_NONE {
            CB_REASON_GOVERNANCE_EMERGENCY
        } else {
            reason
        };
        if cooldown_blocks == 0 {
            self.manual_halt = true;
            self.halt_until_block = u64::MAX;
        } else {
            self.manual_halt = false;
            self.halt_until_block = current_block.saturating_add(cooldown_blocks);
        }
        self.last_reason = eff_reason;
        self.last_trip_block = current_block;
        self.last_trigger_price = self.reference_price;
        self.trip_count = self.trip_count.saturating_add(1);

        self.emit_tripped(
            scope_id,
            eff_reason,
            current_block,
            self.halt_until_block,
            self.reference_price,
            self.last_trigger_price,
        );
    }

    /// Lift any active manual or timed circuit-breaker suspension immediately.
    pub fn resume(&mut self, scope_id: [u8; 32], actor: &[u8; 20], current_block: u64) {
        self.manual_halt = false;
        self.halt_until_block = current_block;
        let mut ev = [0u8; 16];
        ev[0..8].copy_from_slice(&current_block.to_be_bytes());
        ev[8..16].copy_from_slice(&self.reference_price.to_be_bytes());
        events::emit(&[EV_CIRCUIT_BREAKER_RESUMED, scope_id, addr_topic(actor)], &ev);
    }

    /// Update circuit-breaker policy parameters and emit `CircuitBreakerConfigured`.
    pub fn configure(
        &mut self,
        scope_id: [u8; 32],
        enabled: bool,
        max_drop_bps: u16,
        max_spike_bps: u16,
        cooldown_blocks: u32,
    ) {
        self.enabled = enabled;
        self.max_drop_bps = max_drop_bps.min(9_500);
        self.max_spike_bps = max_spike_bps.min(50_000);
        self.cooldown_blocks = cooldown_blocks.clamp(1, 100_000);

        let mut ev = [0u8; 16];
        ev[0..2].copy_from_slice(&self.max_drop_bps.to_be_bytes());
        ev[2..4].copy_from_slice(&self.max_spike_bps.to_be_bytes());
        ev[4..8].copy_from_slice(&self.cooldown_blocks.to_be_bytes());
        ev[8] = u8::from(self.enabled);
        events::emit(&[EV_CIRCUIT_BREAKER_CONFIGURED, scope_id], &ev);
    }

    fn emit_tripped(
        &self,
        scope_id: [u8; 32],
        reason: u8,
        trip_block: u64,
        halt_until_block: u64,
        ref_val: u64,
        trigger_val: u64,
    ) {
        let mut ev = [0u8; 40];
        ev[0] = reason;
        ev[8..16].copy_from_slice(&trip_block.to_be_bytes());
        ev[16..24].copy_from_slice(&halt_until_block.to_be_bytes());
        ev[24..32].copy_from_slice(&ref_val.to_be_bytes());
        ev[32..40].copy_from_slice(&trigger_val.to_be_bytes());
        events::emit(&[EV_CIRCUIT_BREAKER_TRIPPED, scope_id], &ev);
    }

    pub fn to_storage_bytes(&self) -> [u8; CB_STORAGE_BYTES] {
        let mut b = [0u8; CB_STORAGE_BYTES];
        b[0] = CB_WIRE_VERSION;
        b[1] = u8::from(self.enabled);
        b[2] = u8::from(self.manual_halt);
        b[3] = self.last_reason;
        b[4..6].copy_from_slice(&self.max_drop_bps.to_be_bytes());
        b[6..8].copy_from_slice(&self.max_spike_bps.to_be_bytes());
        b[8..12].copy_from_slice(&self.cooldown_blocks.to_be_bytes());
        b[12..16].copy_from_slice(&self.trip_count.to_be_bytes());
        b[16..24].copy_from_slice(&self.last_trip_block.to_be_bytes());
        b[24..32].copy_from_slice(&self.halt_until_block.to_be_bytes());
        b[32..40].copy_from_slice(&self.reference_price.to_be_bytes());
        b[40..48].copy_from_slice(&self.last_trigger_price.to_be_bytes());
        b[48..56].copy_from_slice(&self.last_swept_orders.to_be_bytes());
        b[56..64].copy_from_slice(&self.last_external_shock_block.to_be_bytes());
        b
    }

    pub fn from_storage_bytes(b: &[u8; CB_STORAGE_BYTES]) -> Option<Self> {
        if b[0] != CB_WIRE_VERSION {
            return None;
        }
        Some(Self {
            enabled: b[1] != 0,
            manual_halt: b[2] != 0,
            last_reason: b[3],
            max_drop_bps: u16::from_be_bytes([b[4], b[5]]),
            max_spike_bps: u16::from_be_bytes([b[6], b[7]]),
            cooldown_blocks: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
            trip_count: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
            last_trip_block: u64::from_be_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
            halt_until_block: u64::from_be_bytes([
                b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31],
            ]),
            reference_price: u64::from_be_bytes([
                b[32], b[33], b[34], b[35], b[36], b[37], b[38], b[39],
            ]),
            last_trigger_price: u64::from_be_bytes([
                b[40], b[41], b[42], b[43], b[44], b[45], b[46], b[47],
            ]),
            last_swept_orders: u64::from_be_bytes([
                b[48], b[49], b[50], b[51], b[52], b[53], b[54], b[55],
            ]),
            last_external_shock_block: u64::from_be_bytes([
                b[56], b[57], b[58], b[59], b[60], b[61], b[62], b[63],
            ]),
        })
    }

    pub fn load_or_default(key: &[u8], default_state: Self) -> Self {
        let mut raw = [0u8; CB_STORAGE_BYTES];
        if storage::get_into(key, &mut raw) == Some(CB_STORAGE_BYTES) {
            if let Some(st) = Self::from_storage_bytes(&raw) {
                return st;
            }
        }
        default_state
    }

    pub fn save(&self, key: &[u8]) {
        let raw = self.to_storage_bytes();
        storage::set(key, &raw);
    }

    /// Encode canonical `72`-byte ABI bytes view payload shared identically by `dex-clob` and
    /// `betting-exchange`:
    /// - `[0]`: `is_halted: u8` (`1` if currently suspended at `current_block`, else `0`)
    /// - `[1]`: `enabled: u8`
    /// - `[2]`: `manual_halt: u8`
    /// - `[3]`: `last_reason: u8`
    /// - `[4..6]`: `max_drop_bps: u16`
    /// - `[6..8]`: `max_spike_bps: u16`
    /// - `[8..12]`: `cooldown_blocks: u32`
    /// - `[12..16]`: `trip_count: u32`
    /// - `[16..24]`: `current_block: u64`
    /// - `[24..32]`: `last_trip_block: u64`
    /// - `[32..40]`: `halt_until_block: u64`
    /// - `[40..48]`: `reference_price: u64`
    /// - `[48..56]`: `last_trigger_price: u64`
    /// - `[56..64]`: `last_swept_orders: u64`
    /// - `[64..72]`: `last_external_shock_block: u64`
    pub fn encode_view_bytes(&self, current_block: u64) -> [u8; CB_VIEW_BYTES] {
        let mut out = [0u8; CB_VIEW_BYTES];
        out[0] = u8::from(self.is_halted(current_block));
        out[1] = u8::from(self.enabled);
        out[2] = u8::from(self.manual_halt);
        out[3] = self.last_reason;
        out[4..6].copy_from_slice(&self.max_drop_bps.to_be_bytes());
        out[6..8].copy_from_slice(&self.max_spike_bps.to_be_bytes());
        out[8..12].copy_from_slice(&self.cooldown_blocks.to_be_bytes());
        out[12..16].copy_from_slice(&self.trip_count.to_be_bytes());
        out[16..24].copy_from_slice(&current_block.to_be_bytes());
        out[24..32].copy_from_slice(&self.last_trip_block.to_be_bytes());
        out[32..40].copy_from_slice(&self.halt_until_block.to_be_bytes());
        out[40..48].copy_from_slice(&self.reference_price.to_be_bytes());
        out[48..56].copy_from_slice(&self.last_trigger_price.to_be_bytes());
        out[56..64].copy_from_slice(&self.last_swept_orders.to_be_bytes());
        out[64..72].copy_from_slice(&self.last_external_shock_block.to_be_bytes());
        out
    }
}

/// Map a `LexiWorldCup` `shock_kind` (`1 = Goal`, `2 = Red Card`, `3 = Penalty`) to its canonical
/// `CB_REASON_*` code.
#[inline]
pub const fn reason_from_soccer_shock_kind(shock_kind: u8, is_danger_state: bool) -> u8 {
    match shock_kind {
        1 => CB_REASON_MATCH_GOAL,
        2 => CB_REASON_MATCH_RED_CARD,
        3 => CB_REASON_MATCH_PENALTY,
        _ => {
            if is_danger_state {
                CB_REASON_MATCH_PENALTY
            } else {
                CB_REASON_ORACLE_JUMP
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock;

    #[test]
    fn test_luld_price_band_and_roundtrip_codec() {
        mock::reset();
        mock::set_self_address([0xAA; 20]);

        let mut cb = CircuitBreakerState::default_dex();
        cb.update_reference(1_000); // $10.00 reference

        // Within [-20%, +35%] = [800, 1350] -> allowed
        assert_eq!(cb.check_price_band(800), None);
        assert_eq!(cb.check_price_band(1_350), None);

        // Crash to 790 (< 800) -> CB_REASON_PRICE_CRASH_DOWN
        assert_eq!(
            cb.check_price_band(790),
            Some((CB_REASON_PRICE_CRASH_DOWN, 800, 1_350))
        );
        // Spike to 1360 (> 1350) -> CB_REASON_PRICE_SPIKE_UP
        assert_eq!(
            cb.check_price_band(1_360),
            Some((CB_REASON_PRICE_SPIKE_UP, 800, 1_350))
        );

        cb.trip_auto([0x11; 32], 50, CB_REASON_PRICE_CRASH_DOWN, 1_000, 790, 2, 0);
        assert!(cb.is_halted(50));
        assert!(cb.is_halted(53));
        assert!(!cb.is_halted(54));
        assert_eq!(cb.trip_count, 1);

        cb.save(b"test:cb");
        let loaded = CircuitBreakerState::load_or_default(b"test:cb", CircuitBreakerState::default_dex());
        assert_eq!(loaded, cb);

        let view = loaded.encode_view_bytes(52);
        assert_eq!(view[0], 1); // halted at block 52
        assert_eq!(view[3], CB_REASON_PRICE_CRASH_DOWN);
    }
}
