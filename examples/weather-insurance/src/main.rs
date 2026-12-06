//! # `weather-insurance` (`weather_insurance.wasm`) — Parametric Weather Insurance & Reinsurance CLOB HFS
//!
//! Zero-float (`#![deny(clippy::float_arithmetic)]`), 100%-collateralized Parametric Weather
//! Insurance, Catastrophe Underwriting & Secondary Reinsurance Exchange (`HFS_TYPE_WEATHER_INSURANCE`):
//! - **Underwriters (Sellers)** quote minimum required premium rate `p` (`100..=9900` bps) per `$1.00`
//!   coverage unit and escrow `100%` of net statutory claim reserve `(10_000 - p)` up-front.
//! - **Policyholders (Buyers)** pay only the upfront policy premium `p` per `$1.00` of weather protection.
//! - **Mandatory `HFS_TYPE_WEATHER_ORACLE` Gate & Cutoff Protection**: Rejects unverified or weak panels
//!   and halts new primary underwriting after `trading_cutoff_block` while keeping secondary reinsurance
//!   (`buyReinsurance`) & policy assignment (`assignPolicy`) open with `$0` extra cash required.
//! - **Exact Binary Cliff & Proportional Linear Ramp Settlement**: Distributes `settled_payout_bps`
//!   (`0..=10,000` bps) per lot to Policyholders and `(10_000 - settled_payout_bps)` per lot to
//!   Underwriters, preserving exact statutory escrow conservation to the `0.0001` ledger unit.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
#![deny(clippy::float_arithmetic)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::{
    require_approved_hfs_code_hash, require_valid_identity, ERR_ALREADY_EXECUTED_IN_BLOCK,
    ERR_INVALID_DEX_ORDER, ERR_NOT_ORDER_OWNER, ERR_ORDERBOOK_FULL, ERR_ORDER_ALREADY_CANCELLED,
    ERR_ORDER_NOT_FOUND, HFS_TYPE_WEATHER_ORACLE,
};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const LOT_PAYOUT_UNITS: u64 = 10_000; // $1.0000 per policy coverage lot (4 decimals)
pub const PRICE_MIN_BPS: u64 = 100; // 1.00% ($0.0100 premium -> 100.0x gross coverage)
pub const PRICE_MAX_BPS: u64 = 9_900; // 99.00% ($0.9900 premium)

pub const DEMO_BANKROLL_GRANT: u64 = 25_000_000; // $2,500.00 demo policyholder / underwriter treasury
pub const MIN_REQUIRED_ORACLE_REPORTERS: u8 = 3;
pub const MIN_REQUIRED_ORACLE_QUORUM: u8 = 2;
pub const MIN_REQUIRED_TOTAL_BOND: u64 = 3_000_000; // >= $300.00 aggregate bonded meteorological stake

pub const MAX_MARKETS: usize = 320;
pub const MAX_PRICE_LEVELS: usize = 64;
pub const MAX_ACTIVE_ORDERS_PER_SIDE: usize = 128;
pub const MAX_PENDING_PER_MARKET: usize = 128;
pub const MAX_AUTO_PUSH_SETTLE: u64 = 96;

const NONE_LVL: u16 = 0;
const NONE_ORD: u64 = 0;

pub const SIDE_BID: u8 = 1; // Policyholder Coverage Bid (Insured)
pub const SIDE_ASK: u8 = 2; // Underwriter Capacity Offer (Insurer / Syndicate)

pub const STATUS_PENDING: u8 = 0;
pub const STATUS_ACTIVE: u8 = 1;
pub const STATUS_FILLED: u8 = 2;
pub const STATUS_CANCELLED: u8 = 3;

pub const MKT_NONE: u8 = 0;
pub const MKT_ACTIVE: u8 = 1;
pub const MKT_SETTLED: u8 = 2;

pub const ORACLE_STATUS_ACTIVE: u8 = 1;
pub const ORACLE_STATUS_FINALIZED: u8 = 3;

pub const ERR_INSECURE_WEATHER_ORACLE: i32 = -51;
pub const ERR_MARKET_ALREADY_LISTED: i32 = -52;
pub const ERR_MARKET_NOT_FOUND: i32 = -53;
pub const ERR_MARKET_LIMIT_REACHED: i32 = -54;
pub const ERR_MARKET_CLOSED_FOR_TRADING: i32 = -55;
pub const ERR_INSUFFICIENT_POSITION_TO_CLOSE: i32 = -56;
pub const ERR_ORACLE_NOT_FINALIZED: i32 = -57;
pub const ERR_TRADING_CUTOFF_PASSED: i32 = -58;
pub const ERR_FAUCET_DEPLETED: i32 = -46;

const TREE_HEADER_BYTES: usize = 12;
const LEVEL_NODE_BYTES: usize = 48;
const MAX_TREE_BYTES: usize = TREE_HEADER_BYTES + MAX_PRICE_LEVELS * LEVEL_NODE_BYTES;
const MARKET_STATE_BYTES: usize = 200;
const ORDER_RECORD_BYTES: usize = 104;
const POSITION_RECORD_BYTES: usize = 64;
const ORACLE_VER_BYTES: usize = 128;
const POLICY_SUMMARY_ROW_BYTES: usize = 192;

struct MatchScratch {
    b_orders: [BetOrder; MAX_ACTIVE_ORDERS_PER_SIDE],
    a_orders: [BetOrder; MAX_ACTIVE_ORDERS_PER_SIDE],
    b_lvls: [u16; MAX_ACTIVE_ORDERS_PER_SIDE],
    a_lvls: [u16; MAX_ACTIVE_ORDERS_PER_SIDE],
    b_fills: [u64; MAX_ACTIVE_ORDERS_PER_SIDE],
    a_fills: [u64; MAX_ACTIVE_ORDERS_PER_SIDE],
}

impl MatchScratch {
    const fn new() -> Self {
        Self {
            b_orders: [BetOrder::empty(); MAX_ACTIVE_ORDERS_PER_SIDE],
            a_orders: [BetOrder::empty(); MAX_ACTIVE_ORDERS_PER_SIDE],
            b_lvls: [0u16; MAX_ACTIVE_ORDERS_PER_SIDE],
            a_lvls: [0u16; MAX_ACTIVE_ORDERS_PER_SIDE],
            b_fills: [0u64; MAX_ACTIVE_ORDERS_PER_SIDE],
            a_fills: [0u64; MAX_ACTIVE_ORDERS_PER_SIDE],
        }
    }
}

#[cfg(target_arch = "wasm32")]
static mut VIEW_SCRATCH: [u8; 65_536] = [0u8; 65_536];
#[cfg(target_arch = "wasm32")]
static mut MATCH_SCRATCH: MatchScratch = MatchScratch::new();

#[inline]
fn with_view_scratch<R>(f: impl FnOnce(&mut [u8; 65_536]) -> R) -> R {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        f(&mut *core::ptr::addr_of_mut!(VIEW_SCRATCH))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut buf = Box::new([0u8; 65_536]);
        f(&mut buf)
    }
}

#[inline]
fn with_match_scratch<R>(f: impl FnOnce(&mut MatchScratch) -> R) -> R {
    #[cfg(target_arch = "wasm32")]
    unsafe {
        f(&mut *core::ptr::addr_of_mut!(MATCH_SCRATCH))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut s = Box::new(MatchScratch::new());
        f(&mut s)
    }
}

const KEY_INIT: &[u8] = b"wi:init";
const KEY_ADMIN: &[u8] = b"wi:admin";
const KEY_REGISTRY: &[u8] = b"wi:reg";
const KEY_HFS_REGISTRY: &[u8] = b"wi:hfs_reg";
const KEY_QUOTE_LEDGER: &[u8] = b"wi:quote";
const KEY_ESCROW_ID: &[u8] = b"wi:escrow";
const KEY_LOCKED_ESCROW: &[u8] = b"wi:locked";
const KEY_MARKET_COUNT: &[u8] = b"wi:mkt_cnt";
const KEY_ORDER_SEQ: &[u8] = b"wi:ord_seq";

const EV_BX_INIT: [u8; 32] =
    event_topic("WeatherInsuranceInitialized(address,address,address,address)");
const EV_MARKET_LISTED: [u8; 32] =
    event_topic("WeatherPolicyListed(bytes32,address,uint64,uint64,uint64)");
const EV_BET_ORDER_PLACED: [u8; 32] =
    event_topic("WeatherOrderPlaced(bytes32,uint64,address,uint8,uint64,uint64,uint64,uint64)");
const EV_BET_ORDER_CANCELLED: [u8; 32] =
    event_topic("WeatherOrderCancelled(bytes32,uint64,address,uint64,uint64)");
const EV_BET_MARKET_MATCHED: [u8; 32] =
    event_topic("WeatherPolicyMatched(bytes32,uint64,uint64,uint64,uint64,uint64)");
const EV_POLICY_SETTLED: [u8; 32] =
    event_topic("WeatherPolicySettled(bytes32,uint64,uint64,uint64)");
const EV_INDEMNITY_PAID: [u8; 32] =
    event_topic("WeatherIndemnityDistributed(bytes32,address,uint64,uint64)");

hps_entry! {
    "initialize(address,address,address,address)"        => handle_initialize,
    "claimDemoTreasury()"                                => handle_claim_demo_bankroll,
    "listPolicyMarket(bytes32,address)"                  => handle_list_event_market,
    "syncOracleHazard(bytes32)"                          => handle_sync_oracle_probability,
    "buyPolicyByMinMultiple(bytes32,uint64,uint64)"      => handle_place_bid_by_return,
    "underwriteByMaxMultiple(bytes32,uint64,uint64)"     => handle_place_ask_by_return,
    "buyPolicyCoverage(bytes32,uint64,uint64)"           => handle_place_bid,
    "underwritePolicy(bytes32,uint64,uint64)"            => handle_place_ask,
    "assignPolicy(bytes32,uint64,uint64)"                => handle_sell_bought_wager,
    "buyReinsurance(bytes32,uint64,uint64)"              => handle_close_short_liability,
    "buySecondaryPolicy(bytes32,uint64,uint64)"         => handle_buy_secondary_policy,
    "underwriteReinsurance(bytes32,uint64,uint64)"      => handle_underwrite_reinsurance,
    "cancelOrder(uint64)"                                => handle_cancel_order,
    "matchPolicyMarket(bytes32)"                         => handle_match_market,
    "matchAllPolicies()"                                 => handle_match_all_markets,
    "settlePolicyMarket(bytes32)"                        => handle_settle_policy_market,
    "claimIndemnity(bytes32)"                            => handle_claim_indemnity,
    "getPoliciesOverview()"                              => handle_get_policies_overview,
    "getPolicySnapshot(bytes32)"                         => handle_get_policy_snapshot,
    "getAccountPortfolio(address)"                       => handle_get_account_portfolio,
    "getPosition(bytes32,address)"                       => handle_get_position,
    "getOrder(uint64)"                                   => handle_get_order,
    "policyCount()"                                      => handle_market_count,
    "orderCount()"                                       => handle_order_count,
    "lockedReserveUnits()"                               => handle_locked_escrow_units,
    "quoteLedger()"                                      => handle_quote_ledger,
    "escrowIdentity()"                                   => handle_escrow_identity,
    "identityRegistry()"                                 => handle_identity_registry,
    "hfsRegistry()"                                      => handle_hfs_registry,
    "pushSynopticTelemetry(bytes32,uint64,uint64,uint64,uint64)" => handle_push_synoptic_telemetry,
    "getMlHazardScore(bytes32)"                          => handle_get_ml_hazard_score,
}

const ORDER_MODE_PRIMARY: u8 = 0;
const ORDER_MODE_CLOSE_ONLY: u8 = 1;
const ORDER_MODE_TAKEOVER: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BetOrder {
    pub order_id: u64,
    pub market_idx: u16,
    pub trader: [u8; 20],
    pub side: u8,
    pub is_takeover: u8,
    pub status: u8,
    pub price_bps: u64,
    pub orig_qty: u64,
    pub rem_qty: u64,
    pub rem_close_qty: u64,
    pub escrowed_units: u64,
    pub block_number: u64,
    pub prev_order_id: u64,
    pub next_order_id: u64,
}

impl BetOrder {
    pub const fn empty() -> Self {
        Self {
            order_id: 0,
            market_idx: 0,
            trader: [0u8; 20],
            side: 0,
            is_takeover: 0,
            status: 0,
            price_bps: 0,
            orig_qty: 0,
            rem_qty: 0,
            rem_close_qty: 0,
            escrowed_units: 0,
            block_number: 0,
            prev_order_id: 0,
            next_order_id: 0,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct MarketState {
    pub market_idx: u16,
    pub status: u8,
    pub is_void: u8,
    pub settled_payout_bps: u16,
    pub oracle_reporter_count: u8,
    pub oracle_quorum_m: u8,
    pub event_id: [u8; 32],
    pub oracle_addr: [u8; 20],
    pub oracle_prob_bps: u64,
    pub oracle_prob_seq: u64,
    pub last_clearing_price_bps: u64,
    pub last_match_block: u64,
    pub settled_cohort_block: u64,
    pub settled_cohort_set: u8,
    pub explicit_match_block: u64,
    pub explicit_match_set: u8,
    pub open_pairs: u64,
    pub resting_escrow_units: u64,
    pub total_matched_lots: u64,
    pub total_settled_payout: u64,
    pub pending_head: u64,
    pub pending_tail: u64,
    pub pending_count: u64,
    pub active_bids: u64,
    pub active_asks: u64,
    pub trader_count: u64,
    pub void_settle_price_bps: u64,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct TraderPosition {
    pub long_lots: u64,
    pub reserved_long_lots: u64,
    pub short_lots: u64,
    pub reserved_short_lots: u64,
    pub long_cost_units: u64,
    pub short_liab_units: u64,
    pub realized_proceeds_units: u64,
    pub settled_claimed: u8,
}

#[derive(Clone, Copy, Default)]
struct PerilVerification {
    exists: bool,
    status: u8,
    reporter_count: u8,
    quorum_m: u8,
    metric_kind: u8,
    direction: u8,
    payout_mode: u8,
    is_void: u8,
    current_hazard_bps: u64,
    telemetry_seq: u64,
    trading_cutoff_block: u64,
    coverage_end_block: u64,
    total_bonded_units: u64,
    attach_val: i64,
    exhaust_val: i64,
    final_payout_bps: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PriceLevelNode {
    pub price: u64,
    pub total_qty: u64,
    pub head_order_id: u64,
    pub tail_order_id: u64,
    pub left: u16,
    pub right: u16,
    pub parent: u16,
    pub prev_better: u16,
    pub next_worse: u16,
    pub order_count: u16,
    pub height: u8,
}

pub struct PriceLevelArena {
    pub is_bid: bool,
    pub root: u16,
    pub best_head: u16,
    pub worst_tail: u16,
    pub active_levels: u16,
    pub high_water: u16,
    pub free_head: u16,
    pub nodes: [PriceLevelNode; MAX_PRICE_LEVELS],
}

impl PriceLevelArena {
    pub fn new(is_bid: bool) -> Self {
        Self {
            is_bid,
            root: NONE_LVL,
            best_head: NONE_LVL,
            worst_tail: NONE_LVL,
            active_levels: 0,
            high_water: 0,
            free_head: NONE_LVL,
            nodes: [PriceLevelNode::default(); MAX_PRICE_LEVELS],
        }
    }

    #[inline]
    pub fn is_better(&self, a: u64, b: u64) -> bool {
        if self.is_bid {
            a > b
        } else {
            a < b
        }
    }

    #[inline]
    pub fn node(&self, idx: u16) -> &PriceLevelNode {
        &self.nodes[(idx - 1) as usize]
    }

    #[inline]
    pub fn node_mut(&mut self, idx: u16) -> &mut PriceLevelNode {
        &mut self.nodes[(idx - 1) as usize]
    }

    #[inline]
    fn height_of(&self, idx: u16) -> i16 {
        if idx == NONE_LVL {
            0
        } else {
            self.node(idx).height as i16
        }
    }

    #[inline]
    fn update_height(&mut self, idx: u16) {
        let hl = self.height_of(self.node(idx).left);
        let hr = self.height_of(self.node(idx).right);
        self.node_mut(idx).height = (1 + if hl > hr { hl } else { hr }) as u8;
    }

    #[inline]
    fn balance_factor(&self, idx: u16) -> i16 {
        self.height_of(self.node(idx).left) - self.height_of(self.node(idx).right)
    }

    fn alloc_node(&mut self, price: u64) -> Result<u16, i32> {
        let idx = if self.free_head != NONE_LVL {
            let recycled = self.free_head;
            self.free_head = self.node(recycled).next_worse;
            recycled
        } else {
            if (self.high_water as usize) >= MAX_PRICE_LEVELS {
                return Err(ERR_ORDERBOOK_FULL);
            }
            self.high_water += 1;
            self.high_water
        };
        *self.node_mut(idx) = PriceLevelNode {
            price,
            height: 1,
            ..PriceLevelNode::default()
        };
        self.active_levels += 1;
        Ok(idx)
    }

    fn free_node(&mut self, idx: u16) {
        let next_free = self.free_head;
        *self.node_mut(idx) = PriceLevelNode {
            next_worse: next_free,
            height: 0,
            ..PriceLevelNode::default()
        };
        self.free_head = idx;
        self.active_levels = self.active_levels.saturating_sub(1);
        if self.active_levels == 0 {
            self.root = NONE_LVL;
            self.best_head = NONE_LVL;
            self.worst_tail = NONE_LVL;
            self.high_water = 0;
            self.free_head = NONE_LVL;
        }
    }

    pub fn find_price(&self, price: u64) -> u16 {
        let mut cur = self.root;
        let mut guard = 0usize;
        while cur != NONE_LVL && guard < MAX_PRICE_LEVELS {
            let cur_px = self.node(cur).price;
            if price == cur_px {
                return cur;
            }
            cur = if self.is_better(price, cur_px) {
                self.node(cur).left
            } else {
                self.node(cur).right
            };
            guard += 1;
        }
        NONE_LVL
    }

    fn rotate_right(&mut self, y: u16) -> u16 {
        let x = self.node(y).left;
        let t2 = self.node(x).right;
        let p = self.node(y).parent;

        self.node_mut(x).right = y;
        self.node_mut(y).parent = x;
        self.node_mut(y).left = t2;
        if t2 != NONE_LVL {
            self.node_mut(t2).parent = y;
        }
        self.node_mut(x).parent = p;
        if p == NONE_LVL {
            self.root = x;
        } else if self.node(p).left == y {
            self.node_mut(p).left = x;
        } else {
            self.node_mut(p).right = x;
        }
        self.update_height(y);
        self.update_height(x);
        x
    }

    fn rotate_left(&mut self, x: u16) -> u16 {
        let y = self.node(x).right;
        let t2 = self.node(y).left;
        let p = self.node(x).parent;

        self.node_mut(y).left = x;
        self.node_mut(x).parent = y;
        self.node_mut(x).right = t2;
        if t2 != NONE_LVL {
            self.node_mut(t2).parent = x;
        }
        self.node_mut(y).parent = p;
        if p == NONE_LVL {
            self.root = y;
        } else if self.node(p).left == x {
            self.node_mut(p).left = y;
        } else {
            self.node_mut(p).right = y;
        }
        self.update_height(x);
        self.update_height(y);
        y
    }

    fn rebalance_up(&mut self, mut cur: u16) {
        let mut guard = 0usize;
        while cur != NONE_LVL && guard < MAX_PRICE_LEVELS {
            self.update_height(cur);
            let bf = self.balance_factor(cur);
            let next_parent = self.node(cur).parent;
            if bf > 1 {
                let left = self.node(cur).left;
                if self.balance_factor(left) < 0 {
                    self.rotate_left(left);
                }
                self.rotate_right(cur);
            } else if bf < -1 {
                let right = self.node(cur).right;
                if self.balance_factor(right) > 0 {
                    self.rotate_right(right);
                }
                self.rotate_left(cur);
            }
            cur = next_parent;
            guard += 1;
        }
    }

    pub fn find_or_insert(&mut self, price: u64) -> Result<u16, i32> {
        if self.root == NONE_LVL {
            let idx = self.alloc_node(price)?;
            self.root = idx;
            self.best_head = idx;
            self.worst_tail = idx;
            return Ok(idx);
        }

        let mut cur = self.root;
        let mut parent = NONE_LVL;
        let mut go_left = false;
        let mut guard = 0usize;
        while cur != NONE_LVL && guard < MAX_PRICE_LEVELS {
            let cur_px = self.node(cur).price;
            if price == cur_px {
                return Ok(cur);
            }
            parent = cur;
            go_left = self.is_better(price, cur_px);
            cur = if go_left {
                self.node(cur).left
            } else {
                self.node(cur).right
            };
            guard += 1;
        }

        let idx = self.alloc_node(price)?;
        self.node_mut(idx).parent = parent;
        if go_left {
            let pred = self.node(parent).prev_better;
            self.node_mut(parent).left = idx;
            self.node_mut(idx).prev_better = pred;
            self.node_mut(idx).next_worse = parent;
            self.node_mut(parent).prev_better = idx;
            if pred != NONE_LVL {
                self.node_mut(pred).next_worse = idx;
            } else {
                self.best_head = idx;
            }
        } else {
            let succ = self.node(parent).next_worse;
            self.node_mut(parent).right = idx;
            self.node_mut(idx).prev_better = parent;
            self.node_mut(idx).next_worse = succ;
            self.node_mut(parent).next_worse = idx;
            if succ != NONE_LVL {
                self.node_mut(succ).prev_better = idx;
            } else {
                self.worst_tail = idx;
            }
        }
        self.rebalance_up(parent);
        Ok(idx)
    }

    fn transplant(&mut self, u: u16, v: u16) {
        let up = self.node(u).parent;
        if up == NONE_LVL {
            self.root = v;
        } else if self.node(up).left == u {
            self.node_mut(up).left = v;
        } else {
            self.node_mut(up).right = v;
        }
        if v != NONE_LVL {
            self.node_mut(v).parent = up;
        }
    }

    pub fn remove_node(&mut self, z: u16) {
        if z == NONE_LVL {
            return;
        }
        let pred = self.node(z).prev_better;
        let succ = self.node(z).next_worse;
        if pred != NONE_LVL {
            self.node_mut(pred).next_worse = succ;
        } else {
            self.best_head = succ;
        }
        if succ != NONE_LVL {
            self.node_mut(succ).prev_better = pred;
        } else {
            self.worst_tail = pred;
        }

        let z_left = self.node(z).left;
        let z_right = self.node(z).right;
        let rebalance_start: u16;

        if z_left == NONE_LVL {
            rebalance_start = self.node(z).parent;
            self.transplant(z, z_right);
        } else if z_right == NONE_LVL {
            rebalance_start = self.node(z).parent;
            self.transplant(z, z_left);
        } else {
            let y = succ;
            let y_right = self.node(y).right;
            let y_parent = self.node(y).parent;
            if y_parent == z {
                rebalance_start = y;
            } else {
                rebalance_start = y_parent;
                self.transplant(y, y_right);
                self.node_mut(y).right = z_right;
                self.node_mut(z_right).parent = y;
            }
            self.transplant(z, y);
            self.node_mut(y).left = z_left;
            self.node_mut(z_left).parent = y;
            self.node_mut(y).height = self.node(z).height;
        }

        self.free_node(z);
        if self.root != NONE_LVL && rebalance_start != NONE_LVL {
            self.rebalance_up(rebalance_start);
        }
    }
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[12..32].copy_from_slice(addr);
    t
}

fn u64_topic(v: u64) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[24..32].copy_from_slice(&v.to_be_bytes());
    t
}

/// Convert Buyer's minimum desired net return per `$1.00` invested (`min_net_return_bps`, where
/// `15_000 = +$1.50` net profit / `$2.50` total payout per `$1`) into exact floor stake `P_bid`.
#[inline]
pub fn bid_price_from_min_return_bps(min_net_return_bps: u64) -> Option<u64> {
    if min_net_return_bps == 0 {
        return None;
    }
    let denom = (LOT_PAYOUT_UNITS as u128).checked_add(min_net_return_bps as u128)?;
    let px = ((LOT_PAYOUT_UNITS as u128) * (LOT_PAYOUT_UNITS as u128) / denom) as u64;
    if !(PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&px) {
        None
    } else {
        Some(px)
    }
}

/// Convert Seller's maximum offered net return per `$1.00` Buyer wager (`max_net_return_bps`) into
/// exact ceiling Buyer stake `P_ask` so Seller NEVER pays higher return than `max_net_return_bps`.
#[inline]
pub fn ask_price_from_max_return_bps(max_net_return_bps: u64) -> Option<u64> {
    if max_net_return_bps == 0 {
        return None;
    }
    let denom = (LOT_PAYOUT_UNITS as u128).checked_add(max_net_return_bps as u128)?;
    let numer = (LOT_PAYOUT_UNITS as u128) * (LOT_PAYOUT_UNITS as u128);
    let px = numer.div_ceil(denom) as u64;
    if !(PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&px) {
        None
    } else {
        Some(px)
    }
}

#[inline]
pub fn net_return_bps_from_price(price_bps: u64) -> u64 {
    if price_bps == 0 || price_bps >= LOT_PAYOUT_UNITS {
        return 0;
    }
    ((LOT_PAYOUT_UNITS - price_bps) * LOT_PAYOUT_UNITS) / price_bps
}

fn event_to_mkt_key(event_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"bx:e2m:").push(event_id)
}

fn mkt_state_key(mkt_idx: u16) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"bx:mkt:")
        .push(&mkt_idx.to_be_bytes())
}

fn tree_key(mkt_idx: u16, is_bid: bool) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(if is_bid { b"bx:bt:" } else { b"bx:at:" })
        .push(&mkt_idx.to_be_bytes())
}

fn order_key(order_id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"bx:ord:").push_u64_be(order_id)
}

fn position_key(mkt_idx: u16, trader: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"bx:pos:")
        .push(&mkt_idx.to_be_bytes())
        .push(trader)
}

fn mkt_trader_seen_key(mkt_idx: u16, trader: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new()
        .push(b"bx:tsn:")
        .push(&mkt_idx.to_be_bytes())
        .push(trader)
}

fn mkt_trader_idx_key(mkt_idx: u16, t_idx: u64) -> KeyBuilder<32> {
    KeyBuilder::<32>::new()
        .push(b"bx:tix:")
        .push(&mkt_idx.to_be_bytes())
        .push_u64_be(t_idx)
}

fn mkt_sec_vol_key(mkt_idx: u16) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"bx:svl:")
        .push(&mkt_idx.to_be_bytes())
}

fn mkt_cutoff_pruned_key(mkt_idx: u16) -> KeyBuilder<24> {
    KeyBuilder::<24>::new()
        .push(b"bx:cpr:")
        .push(&mkt_idx.to_be_bytes())
}

fn store_market(m: &MarketState) {
    let k = mkt_state_key(m.market_idx);
    let mut b = [0u8; MARKET_STATE_BYTES];
    b[0..2].copy_from_slice(&m.market_idx.to_be_bytes());
    b[2] = m.status;
    b[3] = m.is_void;
    b[4] = m.oracle_reporter_count;
    b[5] = m.oracle_quorum_m;
    b[6] = m.settled_cohort_set;
    b[7] = m.explicit_match_set;
    b[8..40].copy_from_slice(&m.event_id);
    b[40..60].copy_from_slice(&m.oracle_addr);
    b[60..62].copy_from_slice(&m.settled_payout_bps.to_be_bytes());
    b[64..72].copy_from_slice(&m.oracle_prob_bps.to_be_bytes());
    b[72..80].copy_from_slice(&m.oracle_prob_seq.to_be_bytes());
    b[80..88].copy_from_slice(&m.last_clearing_price_bps.to_be_bytes());
    b[88..96].copy_from_slice(&m.last_match_block.to_be_bytes());
    b[96..104].copy_from_slice(&m.settled_cohort_block.to_be_bytes());
    b[104..112].copy_from_slice(&m.explicit_match_block.to_be_bytes());
    b[112..120].copy_from_slice(&m.open_pairs.to_be_bytes());
    b[120..128].copy_from_slice(&m.resting_escrow_units.to_be_bytes());
    b[128..136].copy_from_slice(&m.total_matched_lots.to_be_bytes());
    b[136..144].copy_from_slice(&m.total_settled_payout.to_be_bytes());
    b[144..152].copy_from_slice(&m.pending_head.to_be_bytes());
    b[152..160].copy_from_slice(&m.pending_tail.to_be_bytes());
    b[160..168].copy_from_slice(&m.pending_count.to_be_bytes());
    b[168..176].copy_from_slice(&m.active_bids.to_be_bytes());
    b[176..184].copy_from_slice(&m.active_asks.to_be_bytes());
    b[184..192].copy_from_slice(&m.trader_count.to_be_bytes());
    b[192..200].copy_from_slice(&m.void_settle_price_bps.to_be_bytes());
    storage::set(k.as_slice(), &b);
}

fn load_market(mkt_idx: u16) -> Option<MarketState> {
    if mkt_idx == 0 {
        return None;
    }
    let k = mkt_state_key(mkt_idx);
    let mut b = [0u8; MARKET_STATE_BYTES];
    if storage::get_into(k.as_slice(), &mut b)? < MARKET_STATE_BYTES {
        return None;
    }
    if b[2] == MKT_NONE {
        return None;
    }
    let mut event_id = [0u8; 32];
    event_id.copy_from_slice(&b[8..40]);
    let mut oracle_addr = [0u8; 20];
    oracle_addr.copy_from_slice(&b[40..60]);
    Some(MarketState {
        market_idx: u16::from_be_bytes([b[0], b[1]]),
        status: b[2],
        is_void: b[3],
        settled_payout_bps: u16::from_be_bytes([b[60], b[61]]),
        oracle_reporter_count: b[4],
        oracle_quorum_m: b[5],
        settled_cohort_set: b[6],
        explicit_match_set: b[7],
        event_id,
        oracle_addr,
        oracle_prob_bps: u64::from_be_bytes([
            b[64], b[65], b[66], b[67], b[68], b[69], b[70], b[71],
        ]),
        oracle_prob_seq: u64::from_be_bytes([
            b[72], b[73], b[74], b[75], b[76], b[77], b[78], b[79],
        ]),
        last_clearing_price_bps: u64::from_be_bytes([
            b[80], b[81], b[82], b[83], b[84], b[85], b[86], b[87],
        ]),
        last_match_block: u64::from_be_bytes([
            b[88], b[89], b[90], b[91], b[92], b[93], b[94], b[95],
        ]),
        settled_cohort_block: u64::from_be_bytes([
            b[96], b[97], b[98], b[99], b[100], b[101], b[102], b[103],
        ]),
        explicit_match_block: u64::from_be_bytes([
            b[104], b[105], b[106], b[107], b[108], b[109], b[110], b[111],
        ]),
        open_pairs: u64::from_be_bytes([
            b[112], b[113], b[114], b[115], b[116], b[117], b[118], b[119],
        ]),
        resting_escrow_units: u64::from_be_bytes([
            b[120], b[121], b[122], b[123], b[124], b[125], b[126], b[127],
        ]),
        total_matched_lots: u64::from_be_bytes([
            b[128], b[129], b[130], b[131], b[132], b[133], b[134], b[135],
        ]),
        total_settled_payout: u64::from_be_bytes([
            b[136], b[137], b[138], b[139], b[140], b[141], b[142], b[143],
        ]),
        pending_head: u64::from_be_bytes([
            b[144], b[145], b[146], b[147], b[148], b[149], b[150], b[151],
        ]),
        pending_tail: u64::from_be_bytes([
            b[152], b[153], b[154], b[155], b[156], b[157], b[158], b[159],
        ]),
        pending_count: u64::from_be_bytes([
            b[160], b[161], b[162], b[163], b[164], b[165], b[166], b[167],
        ]),
        active_bids: u64::from_be_bytes([
            b[168], b[169], b[170], b[171], b[172], b[173], b[174], b[175],
        ]),
        active_asks: u64::from_be_bytes([
            b[176], b[177], b[178], b[179], b[180], b[181], b[182], b[183],
        ]),
        trader_count: u64::from_be_bytes([
            b[184], b[185], b[186], b[187], b[188], b[189], b[190], b[191],
        ]),
        void_settle_price_bps: u64::from_be_bytes([
            b[192], b[193], b[194], b[195], b[196], b[197], b[198], b[199],
        ]),
    })
}

fn load_market_by_event(event_id: &[u8; 32]) -> Option<MarketState> {
    let idx = storage::get_u64(event_to_mkt_key(event_id).as_slice()) as u16;
    load_market(idx)
}

fn load_tree(mkt_idx: u16, is_bid: bool) -> PriceLevelArena {
    let mut tree = PriceLevelArena::new(is_bid);
    let mut buf = [0u8; MAX_TREE_BYTES];
    let k = tree_key(mkt_idx, is_bid);
    let Some(len) = storage::get_into(k.as_slice(), &mut buf) else {
        return tree;
    };
    if len < TREE_HEADER_BYTES {
        return tree;
    }
    tree.root = u16::from_le_bytes([buf[0], buf[1]]);
    tree.best_head = u16::from_le_bytes([buf[2], buf[3]]);
    tree.worst_tail = u16::from_le_bytes([buf[4], buf[5]]);
    tree.active_levels = u16::from_le_bytes([buf[6], buf[7]]);
    tree.high_water = u16::from_le_bytes([buf[8], buf[9]]);
    tree.free_head = u16::from_le_bytes([buf[10], buf[11]]);

    let hw = (tree.high_water as usize).min(MAX_PRICE_LEVELS);
    tree.high_water = hw as u16;
    let mut i = 0usize;
    while i < hw {
        let off = TREE_HEADER_BYTES + i * LEVEL_NODE_BYTES;
        if off + LEVEL_NODE_BYTES > len {
            break;
        }
        let s = &buf[off..off + LEVEL_NODE_BYTES];
        tree.nodes[i] = PriceLevelNode {
            price: u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
            total_qty: u64::from_le_bytes([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]),
            head_order_id: u64::from_le_bytes([
                s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23],
            ]),
            tail_order_id: u64::from_le_bytes([
                s[24], s[25], s[26], s[27], s[28], s[29], s[30], s[31],
            ]),
            left: u16::from_le_bytes([s[32], s[33]]),
            right: u16::from_le_bytes([s[34], s[35]]),
            parent: u16::from_le_bytes([s[36], s[37]]),
            prev_better: u16::from_le_bytes([s[38], s[39]]),
            next_worse: u16::from_le_bytes([s[40], s[41]]),
            order_count: u16::from_le_bytes([s[42], s[43]]),
            height: s[44],
        };
        i += 1;
    }
    tree
}

fn store_tree(mkt_idx: u16, is_bid: bool, tree: &PriceLevelArena) {
    let k = tree_key(mkt_idx, is_bid);
    if tree.active_levels == 0 {
        storage::set(k.as_slice(), &[]);
        return;
    }
    let hw = (tree.high_water as usize).min(MAX_PRICE_LEVELS);
    let total_len = TREE_HEADER_BYTES + hw * LEVEL_NODE_BYTES;
    let mut buf = [0u8; MAX_TREE_BYTES];
    buf[0..2].copy_from_slice(&tree.root.to_le_bytes());
    buf[2..4].copy_from_slice(&tree.best_head.to_le_bytes());
    buf[4..6].copy_from_slice(&tree.worst_tail.to_le_bytes());
    buf[6..8].copy_from_slice(&tree.active_levels.to_le_bytes());
    buf[8..10].copy_from_slice(&(hw as u16).to_le_bytes());
    buf[10..12].copy_from_slice(&tree.free_head.to_le_bytes());

    let mut i = 0usize;
    while i < hw {
        let n = &tree.nodes[i];
        let off = TREE_HEADER_BYTES + i * LEVEL_NODE_BYTES;
        let d = &mut buf[off..off + LEVEL_NODE_BYTES];
        d[0..8].copy_from_slice(&n.price.to_le_bytes());
        d[8..16].copy_from_slice(&n.total_qty.to_le_bytes());
        d[16..24].copy_from_slice(&n.head_order_id.to_le_bytes());
        d[24..32].copy_from_slice(&n.tail_order_id.to_le_bytes());
        d[32..34].copy_from_slice(&n.left.to_le_bytes());
        d[34..36].copy_from_slice(&n.right.to_le_bytes());
        d[36..38].copy_from_slice(&n.parent.to_le_bytes());
        d[38..40].copy_from_slice(&n.prev_better.to_le_bytes());
        d[40..42].copy_from_slice(&n.next_worse.to_le_bytes());
        d[42..44].copy_from_slice(&n.order_count.to_le_bytes());
        d[44] = n.height;
        i += 1;
    }
    storage::set(k.as_slice(), &buf[..total_len]);
}

fn store_order(ord: &BetOrder) {
    let k = order_key(ord.order_id);
    let mut b = [0u8; ORDER_RECORD_BYTES];
    b[0..8].copy_from_slice(&ord.order_id.to_be_bytes());
    b[8..10].copy_from_slice(&ord.market_idx.to_be_bytes());
    b[10] = (ord.side & 0x0f) | ((ord.is_takeover & 0x0f) << 4);
    b[11] = ord.status;
    b[12..32].copy_from_slice(&ord.trader);
    b[32..40].copy_from_slice(&ord.price_bps.to_be_bytes());
    b[40..48].copy_from_slice(&ord.orig_qty.to_be_bytes());
    b[48..56].copy_from_slice(&ord.rem_qty.to_be_bytes());
    b[56..64].copy_from_slice(&ord.rem_close_qty.to_be_bytes());
    b[64..72].copy_from_slice(&ord.escrowed_units.to_be_bytes());
    b[72..80].copy_from_slice(&ord.block_number.to_be_bytes());
    b[80..88].copy_from_slice(&ord.prev_order_id.to_be_bytes());
    b[88..96].copy_from_slice(&ord.next_order_id.to_be_bytes());
    storage::set(k.as_slice(), &b);
}

fn load_order(order_id: u64) -> Option<BetOrder> {
    if order_id == NONE_ORD {
        return None;
    }
    let k = order_key(order_id);
    let mut b = [0u8; ORDER_RECORD_BYTES];
    if storage::get_into(k.as_slice(), &mut b)? < ORDER_RECORD_BYTES {
        return None;
    }
    let mut trader = [0u8; 20];
    trader.copy_from_slice(&b[12..32]);
    Some(BetOrder {
        order_id: u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        market_idx: u16::from_be_bytes([b[8], b[9]]),
        side: b[10] & 0x0f,
        is_takeover: (b[10] >> 4) & 0x0f,
        status: b[11],
        trader,
        price_bps: u64::from_be_bytes([b[32], b[33], b[34], b[35], b[36], b[37], b[38], b[39]]),
        orig_qty: u64::from_be_bytes([b[40], b[41], b[42], b[43], b[44], b[45], b[46], b[47]]),
        rem_qty: u64::from_be_bytes([b[48], b[49], b[50], b[51], b[52], b[53], b[54], b[55]]),
        rem_close_qty: u64::from_be_bytes([
            b[56], b[57], b[58], b[59], b[60], b[61], b[62], b[63],
        ]),
        escrowed_units: u64::from_be_bytes([
            b[64], b[65], b[66], b[67], b[68], b[69], b[70], b[71],
        ]),
        block_number: u64::from_be_bytes([
            b[72], b[73], b[74], b[75], b[76], b[77], b[78], b[79],
        ]),
        prev_order_id: u64::from_be_bytes([
            b[80], b[81], b[82], b[83], b[84], b[85], b[86], b[87],
        ]),
        next_order_id: u64::from_be_bytes([
            b[88], b[89], b[90], b[91], b[92], b[93], b[94], b[95],
        ]),
    })
}

fn load_position(mkt_idx: u16, trader: &[u8; 20]) -> TraderPosition {
    let k = position_key(mkt_idx, trader);
    let mut b = [0u8; POSITION_RECORD_BYTES];
    match storage::get_into(k.as_slice(), &mut b) {
        Some(n) if n >= POSITION_RECORD_BYTES => TraderPosition {
            long_lots: u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            reserved_long_lots: u64::from_be_bytes([
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
            ]),
            short_lots: u64::from_be_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
            reserved_short_lots: u64::from_be_bytes([
                b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31],
            ]),
            long_cost_units: u64::from_be_bytes([
                b[32], b[33], b[34], b[35], b[36], b[37], b[38], b[39],
            ]),
            short_liab_units: u64::from_be_bytes([
                b[40], b[41], b[42], b[43], b[44], b[45], b[46], b[47],
            ]),
            realized_proceeds_units: u64::from_be_bytes([
                b[48], b[49], b[50], b[51], b[52], b[53], b[54], b[55],
            ]),
            settled_claimed: b[56],
        },
        _ => TraderPosition::default(),
    }
}

fn store_position(mkt_idx: u16, trader: &[u8; 20], pos: &TraderPosition) {
    let k = position_key(mkt_idx, trader);
    let mut b = [0u8; POSITION_RECORD_BYTES];
    b[0..8].copy_from_slice(&pos.long_lots.to_be_bytes());
    b[8..16].copy_from_slice(&pos.reserved_long_lots.to_be_bytes());
    b[16..24].copy_from_slice(&pos.short_lots.to_be_bytes());
    b[24..32].copy_from_slice(&pos.reserved_short_lots.to_be_bytes());
    b[32..40].copy_from_slice(&pos.long_cost_units.to_be_bytes());
    b[40..48].copy_from_slice(&pos.short_liab_units.to_be_bytes());
    b[48..56].copy_from_slice(&pos.realized_proceeds_units.to_be_bytes());
    b[56] = pos.settled_claimed;
    storage::set(k.as_slice(), &b);
}

fn register_market_trader_if_needed(mkt: &mut MarketState, trader: &[u8; 20]) {
    let sk = mkt_trader_seen_key(mkt.market_idx, trader);
    if storage::get_u64(sk.as_slice()) == 0 {
        storage::set_u64(sk.as_slice(), 1);
        let idx = mkt.trader_count;
        storage::set_address(mkt_trader_idx_key(mkt.market_idx, idx).as_slice(), trader);
        mkt.trader_count = mkt.trader_count.saturating_add(1);
    }
}

fn ensure_initialized_and_valid_caller() -> Result<([u8; 20], [u8; 20]), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-10)?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;
    Ok((registry, caller))
}

fn call_dex_transfer(
    ledger: &[u8; 20],
    from_identity: &[u8; 20],
    to_identity: &[u8; 20],
    amount: u64,
) -> Result<(), i32> {
    if amount == 0 || from_identity == to_identity {
        return Ok(());
    }
    let cd = CallEncoder::<128>::new(const { selector("dexTransfer(address,address,uint64)") })
        .push_address(from_identity)
        .push_address(to_identity)
        .push_u64(amount);
    let ok = call::call_bool(ledger, cd.as_slice())?;
    if !ok {
        return Err(-16);
    }
    Ok(())
}

fn call_balance_of(ledger: &[u8; 20], holder: &[u8; 20]) -> Result<u64, i32> {
    let cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") }).push_address(holder);
    call::static_call_u64(ledger, cd.as_slice())
}

fn read_u64_be(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

fn query_oracle_verification(
    oracle_addr: &[u8; 20],
    peril_id: &[u8; 32],
) -> Result<PerilVerification, i32> {
    let cd = CallEncoder::<64>::new(const { selector("getPerilVerification(bytes32)") })
        .push_bytes32(peril_id);
    let raw = call::static_call_raw(oracle_addr, cd.as_slice())
        .map_err(|_| ERR_INSECURE_WEATHER_ORACLE)?;
    if raw.len() < 64 + ORACLE_VER_BYTES {
        return Err(ERR_INSECURE_WEATHER_ORACLE);
    }
    let v = &raw[64..64 + ORACLE_VER_BYTES];
    Ok(PerilVerification {
        exists: v[0] == 1,
        status: v[1],
        reporter_count: v[2],
        quorum_m: v[3],
        metric_kind: v[4],
        direction: v[5],
        payout_mode: v[6],
        is_void: v[7],
        current_hazard_bps: read_u64_be(v, 8),
        telemetry_seq: read_u64_be(v, 16),
        trading_cutoff_block: read_u64_be(v, 24),
        coverage_end_block: read_u64_be(v, 32),
        total_bonded_units: read_u64_be(v, 48),
        attach_val: read_u64_be(v, 56) as i64,
        exhaust_val: read_u64_be(v, 64) as i64,
        final_payout_bps: read_u64_be(v, 88),
    })
}

fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-11);
    }
    let registry = args.address(0).ok_or(-3)?;
    let hfs_registry = args.address(1).ok_or(-3)?;
    let quote_ledger = args.address(2).ok_or(-3)?;
    let escrow_identity = args.address(3).ok_or(-3)?;

    if registry == [0u8; 20]
        || hfs_registry == [0u8; 20]
        || quote_ledger == [0u8; 20]
        || escrow_identity == [0u8; 20]
    {
        return Err(ERR_INVALID_DEX_ORDER);
    }
    require_valid_identity(&registry, &escrow_identity)?;

    let admin = context::msg_sender();
    storage::set_address(KEY_ADMIN, &admin);
    storage::set_address(KEY_REGISTRY, &registry);
    storage::set_address(KEY_HFS_REGISTRY, &hfs_registry);
    storage::set_address(KEY_QUOTE_LEDGER, &quote_ledger);
    storage::set_address(KEY_ESCROW_ID, &escrow_identity);
    storage::set_u64(KEY_INIT, 1);

    let mut ev = [0u8; 40];
    ev[0..20].copy_from_slice(&quote_ledger);
    ev[20..40].copy_from_slice(&escrow_identity);
    events::emit(
        &[
            EV_BX_INIT,
            addr_topic(&registry),
            addr_topic(&hfs_registry),
        ],
        &ev,
    );
    ret::write_bool(true);
    Ok(())
}

/// Transfers `$500.00` (`5_000_000` units) from `escrowIdentity`'s unencumbered bankroll pool
/// (`balanceOf(escrow) - locked_escrow`) so any verified Identity can test prefunded wagers in 1 click.
fn handle_claim_demo_bankroll(_args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;
    if caller == escrow_id {
        return Err(ERR_INVALID_DEX_ORDER);
    }
    let quote_ledger = storage::get_address(KEY_QUOTE_LEDGER).ok_or(-10)?;
    let escrow_bal = call_balance_of(&quote_ledger, &escrow_id)?;
    let locked = storage::get_u64(KEY_LOCKED_ESCROW);
    let free_pool = escrow_bal.saturating_sub(locked);
    if free_pool < DEMO_BANKROLL_GRANT {
        return Err(ERR_FAUCET_DEPLETED);
    }
    call_dex_transfer(&quote_ledger, &escrow_id, &caller, DEMO_BANKROLL_GRANT)?;
    ret::write_u64_word(DEMO_BANKROLL_GRANT);
    Ok(())
}

/// Lists a new Event Market ONLY if `oracleAddr` passes BOTH:
/// 1. `HfsRegistry` canonical `HFS_TYPE_WEATHER_ORACLE` WASM `code_hash` verification, AND
/// 2. Live on-chain `EventOracle` BFT quorum (`>= 3` bonded Identity reporters, `quorum_m * 2 > N`,
///    `total_bonded_units >= MIN_REQUIRED_TOTAL_BOND`, active status, valid initial probability).
fn handle_list_event_market(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _caller) = ensure_initialized_and_valid_caller()?;
    let event_id = args.bytes32(0).ok_or(-3)?;
    let oracle_addr = args.address(1).ok_or(-3)?;
    if event_id == [0u8; 32] || oracle_addr == [0u8; 20] {
        return Err(ERR_INSECURE_WEATHER_ORACLE);
    }
    if storage::get_u64(event_to_mkt_key(&event_id).as_slice()) != 0 {
        return Err(ERR_MARKET_ALREADY_LISTED);
    }

    let mkt_cnt = storage::get_u64(KEY_MARKET_COUNT);
    if (mkt_cnt as usize) >= MAX_MARKETS {
        return Err(ERR_MARKET_LIMIT_REACHED);
    }

    let hfs_reg = storage::get_address(KEY_HFS_REGISTRY).ok_or(-10)?;
    require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_WEATHER_ORACLE, &oracle_addr)?;

    let ver = query_oracle_verification(&oracle_addr, &event_id)?;
    if !ver.exists
        || ver.status != ORACLE_STATUS_ACTIVE
        || ver.reporter_count < MIN_REQUIRED_ORACLE_REPORTERS
        || ver.quorum_m < MIN_REQUIRED_ORACLE_QUORUM
        || (ver.quorum_m as usize) * 2 <= (ver.reporter_count as usize)
        || ver.total_bonded_units < MIN_REQUIRED_TOTAL_BOND
        || !(PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&ver.current_hazard_bps)
    {
        return Err(ERR_INSECURE_WEATHER_ORACLE);
    }

    let mkt_idx = (mkt_cnt + 1) as u16;
    let mkt = MarketState {
        market_idx: mkt_idx,
        status: MKT_ACTIVE,
        is_void: 0,
        settled_payout_bps: 0,
        oracle_reporter_count: ver.reporter_count,
        oracle_quorum_m: ver.quorum_m,
        event_id,
        oracle_addr,
        oracle_prob_bps: ver.current_hazard_bps,
        oracle_prob_seq: ver.telemetry_seq,
        last_clearing_price_bps: ver.current_hazard_bps,
        void_settle_price_bps: ver.current_hazard_bps,
        ..MarketState::default()
    };
    store_market(&mkt);
    storage::set_u64(event_to_mkt_key(&event_id).as_slice(), mkt_idx as u64);
    storage::set_u64(KEY_MARKET_COUNT, mkt_idx as u64);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(mkt_idx as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&ver.current_hazard_bps.to_be_bytes());
    ev[16..24].copy_from_slice(&(ver.quorum_m as u64).to_be_bytes());
    events::emit(&[EV_MARKET_LISTED, event_id, addr_topic(&oracle_addr)], &ev);

    ret::write_u64_word(mkt_idx as u64);
    Ok(())
}

fn handle_sync_oracle_probability(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let event_id = args.bytes32(0).ok_or(-3)?;
    let mut mkt = load_market_by_event(&event_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    if mkt.status == MKT_ACTIVE {
        let ver = query_oracle_verification(&mkt.oracle_addr, &event_id)?;
        if (PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&ver.current_hazard_bps) {
            mkt.oracle_prob_bps = ver.current_hazard_bps;
            mkt.void_settle_price_bps = ver.current_hazard_bps;
        }
        mkt.oracle_prob_seq = ver.telemetry_seq;
        store_market(&mkt);
    }
    ret::write_u64_word(mkt.oracle_prob_bps);
    Ok(())
}

fn append_order_to_level(tree: &mut PriceLevelArena, lvl_idx: u16, ord: &mut BetOrder) {
    let old_tail = tree.node(lvl_idx).tail_order_id;
    ord.status = STATUS_ACTIVE;
    ord.prev_order_id = old_tail;
    ord.next_order_id = NONE_ORD;

    if old_tail != NONE_ORD {
        if let Some(mut tail_ord) = load_order(old_tail) {
            tail_ord.next_order_id = ord.order_id;
            store_order(&tail_ord);
        }
    } else {
        tree.node_mut(lvl_idx).head_order_id = ord.order_id;
    }

    let lvl = tree.node_mut(lvl_idx);
    lvl.tail_order_id = ord.order_id;
    lvl.total_qty = lvl.total_qty.saturating_add(ord.rem_qty);
    lvl.order_count = lvl.order_count.saturating_add(1);
    store_order(ord);
}

fn place_order_core(
    event_id: &[u8; 32],
    side: u8,
    price_bps: u64,
    lots: u64,
    order_mode: u8,
) -> Result<u64, i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    if !(PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&price_bps) || lots == 0 {
        return Err(ERR_INVALID_DEX_ORDER);
    }

    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;
    if caller == escrow_id {
        return Err(ERR_INVALID_DEX_ORDER);
    }

    let mut mkt = load_market_by_event(event_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    if mkt.status != MKT_ACTIVE {
        return Err(ERR_MARKET_CLOSED_FOR_TRADING);
    }

    // Live EventOracle check: sync latest probability AND ensure outcome voting/finalization has NOT started!
    let ver = query_oracle_verification(&mkt.oracle_addr, event_id)?;
    if ver.status != ORACLE_STATUS_ACTIVE {
        return Err(ERR_MARKET_CLOSED_FOR_TRADING);
    }
    let now_blk = context::block_number();
    if order_mode == ORDER_MODE_PRIMARY && now_blk >= ver.trading_cutoff_block {
        return Err(ERR_TRADING_CUTOFF_PASSED);
    }
    if now_blk >= ver.coverage_end_block {
        return Err(ERR_MARKET_CLOSED_FOR_TRADING);
    }
    if (PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&ver.current_hazard_bps) {
        mkt.oracle_prob_bps = ver.current_hazard_bps;
        mkt.void_settle_price_bps = ver.current_hazard_bps;
    }
    mkt.oracle_prob_seq = ver.telemetry_seq;

    if (mkt.pending_count as usize) >= MAX_PENDING_PER_MARKET {
        return Err(ERR_ORDERBOOK_FULL);
    }
    let active_side = if side == SIDE_BID {
        mkt.active_bids
    } else {
        mkt.active_asks
    };
    if (active_side as usize) >= MAX_ACTIVE_ORDERS_PER_SIDE {
        return Err(ERR_ORDERBOOK_FULL);
    }

    register_market_trader_if_needed(&mut mkt, &caller);
    let mut pos = load_position(mkt.market_idx, &caller);

    let avail_opp = if side == SIDE_BID {
        pos.short_lots
    } else {
        pos.long_lots
    };

    let (close_qty, is_takeover) = match order_mode {
        ORDER_MODE_CLOSE_ONLY => {
            if avail_opp < lots {
                return Err(ERR_INSUFFICIENT_POSITION_TO_CLOSE);
            }
            (lots, 0u8)
        }
        ORDER_MODE_TAKEOVER => (0u64, 1u8),
        _ => (lots.min(avail_opp), 0u8),
    };
    let open_qty = lots - close_qty;

    if close_qty > 0 {
        if side == SIDE_BID {
            pos.short_lots -= close_qty;
            pos.reserved_short_lots = pos.reserved_short_lots.checked_add(close_qty).ok_or(-15)?;
        } else {
            pos.long_lots -= close_qty;
            pos.reserved_long_lots = pos.reserved_long_lots.checked_add(close_qty).ok_or(-15)?;
        }
    }

    // 100% Fiat Prefunding on the opening portion (`Buyer stake = open_qty * P`, `Seller liability = open_qty * (10_000 - P)`)
    let per_lot_escrow = if side == SIDE_BID {
        price_bps
    } else {
        LOT_PAYOUT_UNITS - price_bps
    };
    let escrowed_units = open_qty.checked_mul(per_lot_escrow).ok_or(-15)?;
    if escrowed_units > 0 {
        let quote_ledger = storage::get_address(KEY_QUOTE_LEDGER).ok_or(-10)?;
        call_dex_transfer(&quote_ledger, &caller, &escrow_id, escrowed_units)?;
        mkt.resting_escrow_units = mkt
            .resting_escrow_units
            .checked_add(escrowed_units)
            .ok_or(-15)?;
        storage::set_u64(
            KEY_LOCKED_ESCROW,
            storage::get_u64(KEY_LOCKED_ESCROW)
                .checked_add(escrowed_units)
                .ok_or(-15)?,
        );
    }
    store_position(mkt.market_idx, &caller, &pos);

    let order_id = storage::get_u64(KEY_ORDER_SEQ)
        .checked_add(1)
        .ok_or(-15)?;
    let arrival_block = context::block_number();
    let old_tail = mkt.pending_tail;

    let ord = BetOrder {
        order_id,
        market_idx: mkt.market_idx,
        trader: caller,
        side,
        is_takeover,
        status: STATUS_PENDING,
        price_bps,
        orig_qty: lots,
        rem_qty: lots,
        rem_close_qty: close_qty,
        escrowed_units,
        block_number: arrival_block,
        prev_order_id: old_tail,
        next_order_id: NONE_ORD,
    };

    if old_tail != NONE_ORD {
        if let Some(mut tail_ord) = load_order(old_tail) {
            tail_ord.next_order_id = order_id;
            store_order(&tail_ord);
        }
    } else {
        mkt.pending_head = order_id;
    }

    store_order(&ord);
    mkt.pending_tail = order_id;
    mkt.pending_count += 1;
    store_market(&mkt);
    storage::set_u64(KEY_ORDER_SEQ, order_id);

    let mut ev = [0u8; 40];
    ev[0] = side;
    ev[8..16].copy_from_slice(&price_bps.to_be_bytes());
    ev[16..24].copy_from_slice(&lots.to_be_bytes());
    ev[24..32].copy_from_slice(&close_qty.to_be_bytes());
    ev[32..40].copy_from_slice(&escrowed_units.to_be_bytes());
    events::emit(
        &[
            EV_BET_ORDER_PLACED,
            *event_id,
            u64_topic(order_id),
            addr_topic(&caller),
        ],
        &ev,
    );

    ret::write_u64_word(order_id);
    Ok(order_id)
}

fn handle_place_bid_by_return(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let min_net_return_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let price_bps = bid_price_from_min_return_bps(min_net_return_bps).ok_or(ERR_INVALID_DEX_ORDER)?;
    let _ = place_order_core(&event_id, SIDE_BID, price_bps, lots, ORDER_MODE_PRIMARY)?;
    Ok(())
}

fn handle_place_ask_by_return(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let max_net_return_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let price_bps = ask_price_from_max_return_bps(max_net_return_bps).ok_or(ERR_INVALID_DEX_ORDER)?;
    let _ = place_order_core(&event_id, SIDE_ASK, price_bps, lots, ORDER_MODE_PRIMARY)?;
    Ok(())
}

fn handle_place_bid(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let _ = place_order_core(&event_id, SIDE_BID, price_bps, lots, ORDER_MODE_PRIMARY)?;
    Ok(())
}

fn handle_place_ask(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let _ = place_order_core(&event_id, SIDE_ASK, price_bps, lots, ORDER_MODE_PRIMARY)?;
    Ok(())
}

/// Secondary Exit for Prior Buyers: sells up to `free_long_lots` with `$0` new fiat required.
fn handle_sell_bought_wager(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let min_sale_price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let _ = place_order_core(&event_id, SIDE_ASK, min_sale_price_bps, lots, ORDER_MODE_CLOSE_ONLY)?;
    Ok(())
}

/// Secondary Exit for Prior Sellers: exits up to `free_short_lots` liability with `$0` new fiat required.
fn handle_close_short_liability(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let max_buyback_price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let _ = place_order_core(&event_id, SIDE_BID, max_buyback_price_bps, lots, ORDER_MODE_CLOSE_ONLY)?;
    Ok(())
}

/// Secondary / Live-Cat Buyer: steps into an already-issued policy being sold via `assignPolicy` (`ΔOI <= 0`).
fn handle_buy_secondary_policy(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let max_buy_price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let _ = place_order_core(&event_id, SIDE_BID, max_buy_price_bps, lots, ORDER_MODE_TAKEOVER)?;
    Ok(())
}

/// Secondary / Live-Cat Reinsurer: assumes ceded liability from a `buyReinsurance` insurer (`ΔOI <= 0`).
fn handle_underwrite_reinsurance(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let min_reins_price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let _ = place_order_core(&event_id, SIDE_ASK, min_reins_price_bps, lots, ORDER_MODE_TAKEOVER)?;
    Ok(())
}

fn unlink_and_refund_single_order(
    mkt: &mut MarketState,
    ord: &mut BetOrder,
    quote_ledger: &[u8; 20],
    escrow_id: &[u8; 20],
) -> Result<(u64, u64), i32> {
    let refund_lots = ord.rem_qty;
    let close_unlock = ord.rem_close_qty;
    let refund_fiat = ord.escrowed_units;
    let prev_id = ord.prev_order_id;
    let next_id = ord.next_order_id;

    if ord.status == STATUS_PENDING {
        if prev_id != NONE_ORD {
            if let Some(mut p_ord) = load_order(prev_id) {
                p_ord.next_order_id = next_id;
                store_order(&p_ord);
            }
        } else {
            mkt.pending_head = next_id;
        }
        if next_id != NONE_ORD {
            if let Some(mut n_ord) = load_order(next_id) {
                n_ord.prev_order_id = prev_id;
                store_order(&n_ord);
            }
        } else {
            mkt.pending_tail = prev_id;
        }
        mkt.pending_count = mkt.pending_count.saturating_sub(1);
    } else if ord.status == STATUS_ACTIVE {
        let is_bid = ord.side == SIDE_BID;
        let mut tree = load_tree(mkt.market_idx, is_bid);
        let lvl_idx = tree.find_price(ord.price_bps);
        if lvl_idx != NONE_LVL {
            if prev_id != NONE_ORD {
                if let Some(mut p_ord) = load_order(prev_id) {
                    p_ord.next_order_id = next_id;
                    store_order(&p_ord);
                }
            } else {
                tree.node_mut(lvl_idx).head_order_id = next_id;
            }
            if next_id != NONE_ORD {
                if let Some(mut n_ord) = load_order(next_id) {
                    n_ord.prev_order_id = prev_id;
                    store_order(&n_ord);
                }
            } else {
                tree.node_mut(lvl_idx).tail_order_id = prev_id;
            }
            let lvl = tree.node_mut(lvl_idx);
            lvl.total_qty = lvl.total_qty.saturating_sub(refund_lots);
            lvl.order_count = lvl.order_count.saturating_sub(1);
            if lvl.order_count == 0 || lvl.total_qty == 0 {
                tree.remove_node(lvl_idx);
            }
            store_tree(mkt.market_idx, is_bid, &tree);
        }
        if is_bid {
            mkt.active_bids = mkt.active_bids.saturating_sub(1);
        } else {
            mkt.active_asks = mkt.active_asks.saturating_sub(1);
        }
    }

    ord.status = STATUS_CANCELLED;
    ord.rem_qty = 0;
    ord.rem_close_qty = 0;
    ord.escrowed_units = 0;
    ord.prev_order_id = NONE_ORD;
    ord.next_order_id = NONE_ORD;
    store_order(ord);

    if close_unlock > 0 {
        let mut pos = load_position(mkt.market_idx, &ord.trader);
        if ord.side == SIDE_BID {
            pos.reserved_short_lots = pos.reserved_short_lots.saturating_sub(close_unlock);
            pos.short_lots = pos.short_lots.saturating_add(close_unlock);
        } else {
            pos.reserved_long_lots = pos.reserved_long_lots.saturating_sub(close_unlock);
            pos.long_lots = pos.long_lots.saturating_add(close_unlock);
        }
        store_position(mkt.market_idx, &ord.trader, &pos);
    }

    if refund_fiat > 0 {
        mkt.resting_escrow_units = mkt.resting_escrow_units.saturating_sub(refund_fiat);
        storage::set_u64(
            KEY_LOCKED_ESCROW,
            storage::get_u64(KEY_LOCKED_ESCROW).saturating_sub(refund_fiat),
        );
        call_dex_transfer(quote_ledger, escrow_id, &ord.trader, refund_fiat)?;
    }

    Ok((refund_lots, refund_fiat))
}

/// $O(1)$ cancel with Last-Look MEV protection (`settle_prior_cohorts_if_needed` runs first if
/// `ord.block_number < current_block`).
fn handle_cancel_order(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let order_id = args.u64(0).ok_or(-3)?;
    let pre_ord = load_order(order_id).ok_or(ERR_ORDER_NOT_FOUND)?;
    if pre_ord.trader != caller {
        return Err(ERR_NOT_ORDER_OWNER);
    }
    if pre_ord.status == STATUS_CANCELLED || pre_ord.status == STATUS_FILLED || pre_ord.rem_qty == 0
    {
        return Err(ERR_ORDER_ALREADY_CANCELLED);
    }

    let current_block = context::block_number();
    if pre_ord.block_number < current_block {
        let mut pre_mkt = load_market(pre_ord.market_idx).ok_or(ERR_MARKET_NOT_FOUND)?;
        if pre_mkt.status == MKT_ACTIVE {
            settle_market_prior_cohorts(&mut pre_mkt, current_block)?;
        }
    }

    let mut ord = load_order(order_id).ok_or(ERR_ORDER_NOT_FOUND)?;
    if ord.status == STATUS_FILLED || ord.rem_qty == 0 {
        ret::write_u64_word(0);
        return Ok(());
    }
    if ord.status == STATUS_CANCELLED {
        return Err(ERR_ORDER_ALREADY_CANCELLED);
    }

    let mut mkt = load_market(ord.market_idx).ok_or(ERR_MARKET_NOT_FOUND)?;
    let quote_ledger = storage::get_address(KEY_QUOTE_LEDGER).ok_or(-10)?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;
    let (refund_lots, refund_fiat) =
        unlink_and_refund_single_order(&mut mkt, &mut ord, &quote_ledger, &escrow_id)?;
    store_market(&mkt);

    let mut ev = [0u8; 16];
    ev[0..8].copy_from_slice(&refund_lots.to_be_bytes());
    ev[8..16].copy_from_slice(&refund_fiat.to_be_bytes());
    events::emit(
        &[
            EV_BET_ORDER_CANCELLED,
            mkt.event_id,
            u64_topic(order_id),
            addr_topic(&caller),
        ],
        &ev,
    );
    ret::write_u64_word(refund_lots);
    Ok(())
}

fn level_qty_breakdown(head_oid: u64) -> (u64, u64, u64) {
    let mut nt_qty = 0u64;
    let mut tk_qty = 0u64;
    let mut cl_qty = 0u64;
    let mut oid = head_oid;
    let mut guard = 0usize;
    while oid != NONE_ORD && guard < MAX_ACTIVE_ORDERS_PER_SIDE {
        let Some(ord) = load_order(oid) else {
            break;
        };
        cl_qty = cl_qty.saturating_add(ord.rem_close_qty);
        if ord.is_takeover != 0 {
            tk_qty = tk_qty.saturating_add(ord.rem_qty);
        } else {
            nt_qty = nt_qty.saturating_add(ord.rem_qty);
        }
        oid = ord.next_order_id;
        guard += 1;
    }
    (nt_qty, tk_qty, cl_qty)
}

fn prune_primary_orders_at_cutoff(
    mkt: &mut MarketState,
    cutoff_block: u64,
    quote_ledger: &[u8; 20],
    escrow_id: &[u8; 20],
) -> Result<(), i32> {
    let pk = mkt_cutoff_pruned_key(mkt.market_idx);
    if storage::get_u64(pk.as_slice()) != 0 {
        return Ok(());
    }

    // 1. Prune any pending primary orders submitted before `cutoff_block`
    let mut p_oid = mkt.pending_head;
    let mut p_guard = 0usize;
    while p_oid != NONE_ORD && p_guard < MAX_PENDING_PER_MARKET {
        let Some(mut ord) = load_order(p_oid) else {
            break;
        };
        let next_oid = ord.next_order_id;
        if ord.block_number < cutoff_block && ord.rem_close_qty == 0 && ord.is_takeover == 0 {
            let _ = unlink_and_refund_single_order(mkt, &mut ord, quote_ledger, escrow_id)?;
        }
        p_oid = next_oid;
        p_guard += 1;
    }

    // 2. Prune any resting primary orders (`rem_close_qty == 0 && is_takeover == 0`) from both trees
    for is_bid in [true, false] {
        let mut stale_ids = [0u64; MAX_ACTIVE_ORDERS_PER_SIDE];
        let mut stale_cnt = 0usize;
        let tree = load_tree(mkt.market_idx, is_bid);
        let mut lvl_idx = tree.best_head;
        let mut l_guard = 0usize;
        while lvl_idx != NONE_LVL && l_guard < MAX_PRICE_LEVELS {
            let lvl = tree.node(lvl_idx);
            let mut oid = lvl.head_order_id;
            let mut o_guard = 0usize;
            while oid != NONE_ORD && o_guard < MAX_ACTIVE_ORDERS_PER_SIDE && stale_cnt < MAX_ACTIVE_ORDERS_PER_SIDE {
                let Some(ord) = load_order(oid) else {
                    break;
                };
                if ord.rem_close_qty == 0 && ord.is_takeover == 0 {
                    stale_ids[stale_cnt] = ord.order_id;
                    stale_cnt += 1;
                }
                oid = ord.next_order_id;
                o_guard += 1;
            }
            lvl_idx = lvl.next_worse;
            l_guard += 1;
        }
        let mut k = 0usize;
        while k < stale_cnt {
            if let Some(mut ord) = load_order(stale_ids[k]) {
                if ord.status == STATUS_ACTIVE && ord.rem_qty > 0 {
                    let _ = unlink_and_refund_single_order(mkt, &mut ord, quote_ledger, escrow_id)?;
                }
            }
            k += 1;
        }
    }

    storage::set_u64(pk.as_slice(), 1);
    Ok(())
}

fn load_crossing_cohorts(
    tree: &PriceLevelArena,
    clearing_price: u64,
    out_orders: &mut [BetOrder; MAX_ACTIVE_ORDERS_PER_SIDE],
    out_lvl_idxs: &mut [u16; MAX_ACTIVE_ORDERS_PER_SIDE],
) -> usize {
    let mut count = 0usize;
    let mut lvl_idx = tree.best_head;
    let mut lvl_guard = 0usize;

    while lvl_idx != NONE_LVL && lvl_guard < MAX_PRICE_LEVELS && count < MAX_ACTIVE_ORDERS_PER_SIDE {
        let lvl = tree.node(lvl_idx);
        let crosses = if tree.is_bid {
            lvl.price >= clearing_price
        } else {
            lvl.price <= clearing_price
        };
        if !crosses {
            break;
        }

        let mut oid = lvl.head_order_id;
        let mut o_guard = 0usize;
        while oid != NONE_ORD
            && count < MAX_ACTIVE_ORDERS_PER_SIDE
            && o_guard < MAX_ACTIVE_ORDERS_PER_SIDE
        {
            let Some(ord) = load_order(oid) else {
                break;
            };
            let next_oid = ord.next_order_id;
            out_orders[count] = ord;
            out_lvl_idxs[count] = lvl_idx;
            count += 1;
            oid = next_oid;
            o_guard += 1;
        }

        lvl_idx = lvl.next_worse;
        lvl_guard += 1;
    }
    count
}

fn allocate_filtered_cohort_pass(
    orders: &[BetOrder; MAX_ACTIVE_ORDERS_PER_SIDE],
    count: usize,
    want_takeover: bool,
    target_volume: u64,
    fills: &mut [u64; MAX_ACTIVE_ORDERS_PER_SIDE],
) -> u64 {
    let mut rem_to_fill = target_volume;
    let mut total_filled = 0u64;
    let mut idx = 0usize;

    while idx < count && rem_to_fill > 0 {
        let cohort_price = orders[idx].price_bps;
        let cohort_block = orders[idx].block_number;

        let mut end = idx + 1;
        while end < count
            && orders[end].price_bps == cohort_price
            && orders[end].block_number == cohort_block
        {
            end += 1;
        }

        let mut cohort_qty = 0u64;
        let mut k = idx;
        while k < end {
            if (orders[k].is_takeover != 0) == want_takeover {
                cohort_qty = cohort_qty.saturating_add(orders[k].rem_qty);
            }
            k += 1;
        }
        if cohort_qty == 0 {
            idx = end;
            continue;
        }

        if rem_to_fill >= cohort_qty {
            k = idx;
            while k < end {
                if (orders[k].is_takeover != 0) == want_takeover {
                    fills[k] = orders[k].rem_qty;
                    total_filled = total_filled.saturating_add(fills[k]);
                }
                k += 1;
            }
            rem_to_fill -= cohort_qty;
        } else {
            k = idx;
            while k < end {
                if (orders[k].is_takeover != 0) == want_takeover {
                    let num = (rem_to_fill as u128) * (orders[k].rem_qty as u128);
                    let fl = (num / (cohort_qty as u128)) as u64;
                    fills[k] = fl;
                    total_filled = total_filled.saturating_add(fl);
                }
                k += 1;
            }
            rem_to_fill = 0;
        }
        idx = end;
    }
    total_filled
}

fn allocate_cohort_fills(
    orders: &[BetOrder; MAX_ACTIVE_ORDERS_PER_SIDE],
    count: usize,
    target_volume: u64,
    fills: &mut [u64; MAX_ACTIVE_ORDERS_PER_SIDE],
) -> u64 {
    let mut z = 0usize;
    let mut nt_avail = 0u64;
    while z < count {
        fills[z] = 0;
        if orders[z].is_takeover == 0 {
            nt_avail = nt_avail.saturating_add(orders[z].rem_qty);
        }
        z += 1;
    }

    let target_nt = target_volume.min(nt_avail);
    let filled_nt = allocate_filtered_cohort_pass(orders, count, false, target_nt, fills);
    let rem_tk = target_volume.saturating_sub(filled_nt);
    let filled_tk = if rem_tk > 0 {
        allocate_filtered_cohort_pass(orders, count, true, rem_tk, fills)
    } else {
        0
    };
    filled_nt.saturating_add(filled_tk)
}

fn commit_filled_prefix_to_tree(
    tree: &mut PriceLevelArena,
    orders: &mut [BetOrder; MAX_ACTIVE_ORDERS_PER_SIDE],
    lvl_idxs: &[u16; MAX_ACTIVE_ORDERS_PER_SIDE],
    fills: &[u64; MAX_ACTIVE_ORDERS_PER_SIDE],
    count: usize,
    active_side_cnt: &mut u64,
) {
    let mut seg_start = 0usize;
    while seg_start < count {
        let lvl_idx = lvl_idxs[seg_start];
        let mut seg_end = seg_start + 1;
        while seg_end < count && lvl_idxs[seg_end] == lvl_idx {
            seg_end += 1;
        }

        let rest_head = orders[seg_end - 1].next_order_id;
        let mut total_lvl_filled = 0u64;
        let mut removed_orders = 0u16;
        let mut surv_idxs = [0usize; MAX_ACTIVE_ORDERS_PER_SIDE];
        let mut surv_cnt = 0usize;

        let mut k = seg_start;
        while k < seg_end {
            let fl = fills[k];
            total_lvl_filled = total_lvl_filled.saturating_add(fl);
            if orders[k].rem_qty == 0 {
                orders[k].status = STATUS_FILLED;
                orders[k].prev_order_id = NONE_ORD;
                orders[k].next_order_id = NONE_ORD;
                store_order(&orders[k]);
                removed_orders += 1;
                *active_side_cnt = active_side_cnt.saturating_sub(1);
            } else {
                surv_idxs[surv_cnt] = k;
                surv_cnt += 1;
            }
            k += 1;
        }

        if surv_cnt > 0 {
            let mut s = 0usize;
            while s < surv_cnt {
                let cur_k = surv_idxs[s];
                orders[cur_k].prev_order_id = if s == 0 {
                    NONE_ORD
                } else {
                    orders[surv_idxs[s - 1]].order_id
                };
                orders[cur_k].next_order_id = if s + 1 < surv_cnt {
                    orders[surv_idxs[s + 1]].order_id
                } else {
                    rest_head
                };
                store_order(&orders[cur_k]);
                s += 1;
            }

            let first_surv_id = orders[surv_idxs[0]].order_id;
            let last_surv_id = orders[surv_idxs[surv_cnt - 1]].order_id;
            let lvl = tree.node_mut(lvl_idx);
            lvl.head_order_id = first_surv_id;
            lvl.total_qty = lvl.total_qty.saturating_sub(total_lvl_filled);
            lvl.order_count = lvl.order_count.saturating_sub(removed_orders);

            if rest_head != NONE_ORD {
                if let Some(mut r_ord) = load_order(rest_head) {
                    if r_ord.prev_order_id != last_surv_id {
                        r_ord.prev_order_id = last_surv_id;
                        store_order(&r_ord);
                    }
                }
            } else {
                tree.node_mut(lvl_idx).tail_order_id = last_surv_id;
            }
        } else if rest_head != NONE_ORD {
            let lvl = tree.node_mut(lvl_idx);
            lvl.head_order_id = rest_head;
            lvl.total_qty = lvl.total_qty.saturating_sub(total_lvl_filled);
            lvl.order_count = lvl.order_count.saturating_sub(removed_orders);
            if let Some(mut r_ord) = load_order(rest_head) {
                r_ord.prev_order_id = NONE_ORD;
                store_order(&r_ord);
            }
        } else {
            tree.remove_node(lvl_idx);
        }

        seg_start = seg_end;
    }
}

fn settle_market_prior_cohorts(mkt: &mut MarketState, current_block: u64) -> Result<u64, i32> {
    if mkt.status != MKT_ACTIVE {
        return Ok(0);
    }
    // Check live EventOracle first: if finalized, settle the market instead of matching stale orders!
    let ver = query_oracle_verification(&mkt.oracle_addr, &mkt.event_id)?;
    if ver.status == ORACLE_STATUS_FINALIZED {
        settle_policy_internal(mkt, ver.is_void, ver.final_payout_bps)?;
        return Ok(0);
    }
    if (PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&ver.current_hazard_bps) {
        mkt.oracle_prob_bps = ver.current_hazard_bps;
        mkt.void_settle_price_bps = ver.current_hazard_bps;
    }
    mkt.oracle_prob_seq = ver.telemetry_seq;

    if mkt.settled_cohort_set == 1 && mkt.settled_cohort_block == current_block {
        store_market(mkt);
        return Ok(0);
    }
    mkt.settled_cohort_set = 1;
    mkt.settled_cohort_block = current_block;

    // If oracle has entered outcome voting (`QUORUM_REACHED`), halt matching until finalization!
    if ver.status != ORACLE_STATUS_ACTIVE {
        store_market(mkt);
        return Ok(0);
    }

    let quote_ledger = storage::get_address(KEY_QUOTE_LEDGER).ok_or(-10)?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;

    // Protect resting pre-cutoff primary underwriters & buyers when crossing into the Live-Cat Window!
    if current_block >= ver.trading_cutoff_block {
        prune_primary_orders_at_cutoff(mkt, ver.trading_cutoff_block, &quote_ledger, &escrow_id)?;
    }

    let mut bid_tree = load_tree(mkt.market_idx, true);
    let mut ask_tree = load_tree(mkt.market_idx, false);
    let mut ingested_count = 0u64;
    let mut guard = 0usize;

    while mkt.pending_head != NONE_ORD && guard < MAX_PENDING_PER_MARKET {
        let Some(mut ord) = load_order(mkt.pending_head) else {
            mkt.pending_head = NONE_ORD;
            mkt.pending_tail = NONE_ORD;
            mkt.pending_count = 0;
            break;
        };
        if ord.block_number >= current_block {
            if ord.prev_order_id != NONE_ORD {
                ord.prev_order_id = NONE_ORD;
                store_order(&ord);
            }
            break;
        }

        let next_pending = ord.next_order_id;
        mkt.pending_count = mkt.pending_count.saturating_sub(1);

        if ord.status == STATUS_PENDING && ord.rem_qty > 0 {
            if ord.side == SIDE_BID {
                if (mkt.active_bids as usize) >= MAX_ACTIVE_ORDERS_PER_SIDE {
                    return Err(ERR_ORDERBOOK_FULL);
                }
                let lvl_idx = bid_tree.find_or_insert(ord.price_bps)?;
                append_order_to_level(&mut bid_tree, lvl_idx, &mut ord);
                mkt.active_bids += 1;
            } else {
                if (mkt.active_asks as usize) >= MAX_ACTIVE_ORDERS_PER_SIDE {
                    return Err(ERR_ORDERBOOK_FULL);
                }
                let lvl_idx = ask_tree.find_or_insert(ord.price_bps)?;
                append_order_to_level(&mut ask_tree, lvl_idx, &mut ord);
                mkt.active_asks += 1;
            }
            ingested_count += 1;
        }
        mkt.pending_head = next_pending;
        guard += 1;
    }

    if mkt.pending_head == NONE_ORD {
        mkt.pending_tail = NONE_ORD;
        mkt.pending_count = 0;
    }

    let no_cross = bid_tree.best_head == NONE_LVL
        || ask_tree.best_head == NONE_LVL
        || bid_tree.node(bid_tree.best_head).price < ask_tree.node(ask_tree.best_head).price;

    if no_cross {
        if ingested_count > 0 {
            store_tree(mkt.market_idx, true, &bid_tree);
            store_tree(mkt.market_idx, false, &ask_tree);
        }
        mkt.last_match_block = current_block;
        store_market(mkt);
        return Ok(0);
    }

    let max_cross_px = bid_tree.node(bid_tree.best_head).price;
    let min_cross_px = ask_tree.node(ask_tree.best_head).price;

    let mut cb_prices = [0u64; MAX_PRICE_LEVELS];
    let mut cb_nt = [0u64; MAX_PRICE_LEVELS];
    let mut cb_tk = [0u64; MAX_PRICE_LEVELS];
    let mut cb_cl = [0u64; MAX_PRICE_LEVELS];
    let mut cb_len = 0usize;
    let mut cur = bid_tree.best_head;
    while cur != NONE_LVL && cb_len < MAX_PRICE_LEVELS {
        let lvl = bid_tree.node(cur);
        if lvl.price < min_cross_px {
            break;
        }
        let (nt_q, tk_q, cl_q) = level_qty_breakdown(lvl.head_order_id);
        cb_prices[cb_len] = lvl.price;
        cb_nt[cb_len] = nt_q;
        cb_tk[cb_len] = tk_q;
        cb_cl[cb_len] = cl_q;
        cb_len += 1;
        cur = lvl.next_worse;
    }

    let mut ca_prices = [0u64; MAX_PRICE_LEVELS];
    let mut ca_nt = [0u64; MAX_PRICE_LEVELS];
    let mut ca_tk = [0u64; MAX_PRICE_LEVELS];
    let mut ca_cl = [0u64; MAX_PRICE_LEVELS];
    let mut ca_len = 0usize;
    cur = ask_tree.best_head;
    while cur != NONE_LVL && ca_len < MAX_PRICE_LEVELS {
        let lvl = ask_tree.node(cur);
        if lvl.price > max_cross_px {
            break;
        }
        let (nt_q, tk_q, cl_q) = level_qty_breakdown(lvl.head_order_id);
        ca_prices[ca_len] = lvl.price;
        ca_nt[ca_len] = nt_q;
        ca_tk[ca_len] = tk_q;
        ca_cl[ca_len] = cl_q;
        ca_len += 1;
        cur = lvl.next_worse;
    }

    let mut candidates = [0u64; MAX_PRICE_LEVELS * 2];
    let mut cand_count = 0usize;
    let mut bi = cb_len;
    let mut ai = 0usize;
    while bi > 0 || ai < ca_len {
        let next_p = if bi > 0 && (ai >= ca_len || cb_prices[bi - 1] <= ca_prices[ai]) {
            let p = cb_prices[bi - 1];
            if ai < ca_len && ca_prices[ai] == p {
                ai += 1;
            }
            bi -= 1;
            p
        } else {
            let p = ca_prices[ai];
            ai += 1;
            p
        };
        if cand_count == 0 || candidates[cand_count - 1] != next_p {
            candidates[cand_count] = next_p;
            cand_count += 1;
        }
    }

    let mut cum_b_nt = 0u64;
    let mut cum_b_tk = 0u64;
    let mut cum_b_cl = 0u64;
    let mut k = 0usize;
    while k < cb_len {
        cum_b_nt = cum_b_nt.saturating_add(cb_nt[k]);
        cum_b_tk = cum_b_tk.saturating_add(cb_tk[k]);
        cum_b_cl = cum_b_cl.saturating_add(cb_cl[k]);
        k += 1;
    }
    let mut cum_a_nt = 0u64;
    let mut cum_a_tk = 0u64;
    let mut cum_a_cl = 0u64;
    let mut b_tail = cb_len;
    let mut a_head = 0usize;

    let mut best_vol = 0u64;
    let mut best_imbalance = u64::MAX;
    let mut best_min_price = 0u64;
    let mut best_max_price = 0u64;
    let mut best_demand = 0u64;
    let mut best_supply = 0u64;

    let mut ci = 0usize;
    while ci < cand_count {
        let p = candidates[ci];
        while b_tail > 0 && cb_prices[b_tail - 1] < p {
            b_tail -= 1;
            cum_b_nt = cum_b_nt.saturating_sub(cb_nt[b_tail]);
            cum_b_tk = cum_b_tk.saturating_sub(cb_tk[b_tail]);
            cum_b_cl = cum_b_cl.saturating_sub(cb_cl[b_tail]);
        }
        while a_head < ca_len && ca_prices[a_head] <= p {
            cum_a_nt = cum_a_nt.saturating_add(ca_nt[a_head]);
            cum_a_tk = cum_a_tk.saturating_add(ca_tk[a_head]);
            cum_a_cl = cum_a_cl.saturating_add(ca_cl[a_head]);
            a_head += 1;
        }
        let eff_demand = cum_b_nt.saturating_add(cum_b_tk.min(cum_a_cl));
        let eff_supply = cum_a_nt.saturating_add(cum_a_tk.min(cum_b_cl));
        let non_tk_cap = cum_b_nt.saturating_add(cum_a_nt);
        let vol = eff_demand.min(eff_supply).min(non_tk_cap);
        if vol > 0 {
            let imb = eff_demand.abs_diff(eff_supply);
            if vol > best_vol || (vol == best_vol && imb < best_imbalance) {
                best_vol = vol;
                best_imbalance = imb;
                best_min_price = p;
                best_max_price = p;
                best_demand = eff_demand;
                best_supply = eff_supply;
            } else if vol == best_vol && imb == best_imbalance {
                best_max_price = p;
            }
        }
        ci += 1;
    }

    if best_vol == 0 {
        if ingested_count > 0 {
            store_tree(mkt.market_idx, true, &bid_tree);
            store_tree(mkt.market_idx, false, &ask_tree);
        }
        mkt.last_match_block = current_block;
        store_market(mkt);
        return Ok(0);
    }

    let clearing_price = if best_demand > best_supply {
        best_max_price
    } else if best_supply > best_demand {
        best_min_price
    } else {
        best_min_price + (best_max_price - best_min_price) / 2
    };

    let matched_vol = with_match_scratch(|ms| -> Result<u64, i32> {
        let b_orders = &mut ms.b_orders;
        let a_orders = &mut ms.a_orders;
        let b_lvls = &mut ms.b_lvls;
        let a_lvls = &mut ms.a_lvls;
        let b_fills = &mut ms.b_fills;
        let a_fills = &mut ms.a_fills;

        let b_cnt = load_crossing_cohorts(&bid_tree, clearing_price, b_orders, b_lvls);
        let a_cnt = load_crossing_cohorts(&ask_tree, clearing_price, a_orders, a_lvls);

        let b_sum = allocate_cohort_fills(b_orders, b_cnt, best_vol, b_fills);
        let a_sum = allocate_cohort_fills(a_orders, a_cnt, best_vol, a_fills);
        let common_vol = b_sum.min(a_sum);
        if b_sum > common_vol {
            let _ = allocate_cohort_fills(b_orders, b_cnt, common_vol, b_fills);
        }
        if a_sum > common_vol {
            let _ = allocate_cohort_fills(a_orders, a_cnt, common_vol, a_fills);
        }
        let final_b = b_fills[..b_cnt].iter().copied().sum::<u64>();
        let final_a = a_fills[..a_cnt].iter().copied().sum::<u64>();
        let mv = final_b.min(final_a);

        // Enforce exact equality on marginal rounding edge cases
        if final_b > mv {
            let mut diff = final_b - mv;
            let mut r = b_cnt;
            while r > 0 && diff > 0 {
                r -= 1;
                let cut = b_fills[r].min(diff);
                b_fills[r] -= cut;
                diff -= cut;
            }
        }
        if final_a > mv {
            let mut diff = final_a - mv;
            let mut r = a_cnt;
            while r > 0 && diff > 0 {
                r -= 1;
                let cut = a_fills[r].min(diff);
                a_fills[r] -= cut;
                diff -= cut;
            }
        }

        if mv == 0 {
            return Ok(0);
        }

        let mut total_bid_opened = 0u64;
        let mut total_ask_closed = 0u64;
        let mut same_trader_annihilated = 0u64;
        let mut total_cash_out_from_escrow = 0u64;

        // 1. Settle filled Bid cohorts (`BUY_CLOSE_SHORT` first, then `BUY_OPEN`)
        let mut i = 0usize;
        while i < b_cnt {
            let fl = b_fills[i];
            if fl > 0 {
                let closed_fl = fl.min(b_orders[i].rem_close_qty);
                let opened_fl = fl - closed_fl;
                b_orders[i].rem_qty -= fl;
                b_orders[i].rem_close_qty -= closed_fl;

                let trader = b_orders[i].trader;
                let mut pos = load_position(mkt.market_idx, &trader);
                let mut payout_to_trader = 0u64;

                if closed_fl > 0 {
                    let prev_tot_short = pos.short_lots + pos.reserved_short_lots;
                    if prev_tot_short > 0 {
                        let cut_liab = ((pos.short_liab_units as u128) * (closed_fl as u128)
                            / (prev_tot_short as u128)) as u64;
                        pos.short_liab_units = pos.short_liab_units.saturating_sub(cut_liab);
                    }
                    pos.reserved_short_lots = pos.reserved_short_lots.saturating_sub(closed_fl);
                    let exit_cash = closed_fl * (LOT_PAYOUT_UNITS - clearing_price);
                    payout_to_trader = payout_to_trader.saturating_add(exit_cash);
                    pos.realized_proceeds_units =
                        pos.realized_proceeds_units.saturating_add(exit_cash);
                }

                if opened_fl > 0 {
                    total_bid_opened = total_bid_opened.saturating_add(opened_fl);
                    let orig_escrow_used = opened_fl * b_orders[i].price_bps;
                    b_orders[i].escrowed_units =
                        b_orders[i].escrowed_units.saturating_sub(orig_escrow_used);
                    mkt.resting_escrow_units =
                        mkt.resting_escrow_units.saturating_sub(orig_escrow_used);

                    let px_improve_refund =
                        opened_fl * b_orders[i].price_bps.saturating_sub(clearing_price);
                    payout_to_trader = payout_to_trader.saturating_add(px_improve_refund);

                    pos.long_lots = pos.long_lots.saturating_add(opened_fl);
                    pos.long_cost_units = pos
                        .long_cost_units
                        .saturating_add(opened_fl * clearing_price);
                }

                // Auto-annihilate if trader now holds both free `long_lots` and `short_lots`
                let annih = pos.long_lots.min(pos.short_lots);
                if annih > 0 {
                    pos.long_lots -= annih;
                    pos.short_lots -= annih;
                    same_trader_annihilated = same_trader_annihilated.saturating_add(annih);
                    let merge_cash = annih * LOT_PAYOUT_UNITS;
                    payout_to_trader = payout_to_trader.saturating_add(merge_cash);
                    pos.realized_proceeds_units =
                        pos.realized_proceeds_units.saturating_add(merge_cash);
                }

                store_position(mkt.market_idx, &trader, &pos);
                if payout_to_trader > 0 {
                    total_cash_out_from_escrow =
                        total_cash_out_from_escrow.saturating_add(payout_to_trader);
                    call_dex_transfer(&quote_ledger, &escrow_id, &trader, payout_to_trader)?;
                }
            }
            i += 1;
        }

        // 2. Settle filled Ask cohorts (`SELL_CLOSE_LONG` first, then `SELL_OPEN`)
        i = 0;
        while i < a_cnt {
            let fl = a_fills[i];
            if fl > 0 {
                let closed_fl = fl.min(a_orders[i].rem_close_qty);
                let opened_fl = fl - closed_fl;
                a_orders[i].rem_qty -= fl;
                a_orders[i].rem_close_qty -= closed_fl;

                let trader = a_orders[i].trader;
                let mut pos = load_position(mkt.market_idx, &trader);
                let mut payout_to_trader = 0u64;

                if closed_fl > 0 {
                    total_ask_closed = total_ask_closed.saturating_add(closed_fl);
                    let prev_tot_long = pos.long_lots + pos.reserved_long_lots;
                    if prev_tot_long > 0 {
                        let cut_cost = ((pos.long_cost_units as u128) * (closed_fl as u128)
                            / (prev_tot_long as u128)) as u64;
                        pos.long_cost_units = pos.long_cost_units.saturating_sub(cut_cost);
                    }
                    pos.reserved_long_lots = pos.reserved_long_lots.saturating_sub(closed_fl);
                    let sale_cash = closed_fl * clearing_price;
                    payout_to_trader = payout_to_trader.saturating_add(sale_cash);
                    pos.realized_proceeds_units =
                        pos.realized_proceeds_units.saturating_add(sale_cash);
                }

                if opened_fl > 0 {
                    let orig_liab_per_lot = LOT_PAYOUT_UNITS - a_orders[i].price_bps;
                    let orig_escrow_used = opened_fl * orig_liab_per_lot;
                    a_orders[i].escrowed_units =
                        a_orders[i].escrowed_units.saturating_sub(orig_escrow_used);
                    mkt.resting_escrow_units =
                        mkt.resting_escrow_units.saturating_sub(orig_escrow_used);

                    let px_improve_refund =
                        opened_fl * clearing_price.saturating_sub(a_orders[i].price_bps);
                    payout_to_trader = payout_to_trader.saturating_add(px_improve_refund);

                    pos.short_lots = pos.short_lots.saturating_add(opened_fl);
                    pos.short_liab_units = pos
                        .short_liab_units
                        .saturating_add(opened_fl * (LOT_PAYOUT_UNITS - clearing_price));
                }

                let annih = pos.long_lots.min(pos.short_lots);
                if annih > 0 {
                    pos.long_lots -= annih;
                    pos.short_lots -= annih;
                    same_trader_annihilated = same_trader_annihilated.saturating_add(annih);
                    let merge_cash = annih * LOT_PAYOUT_UNITS;
                    payout_to_trader = payout_to_trader.saturating_add(merge_cash);
                    pos.realized_proceeds_units =
                        pos.realized_proceeds_units.saturating_add(merge_cash);
                }

                store_position(mkt.market_idx, &trader, &pos);
                if payout_to_trader > 0 {
                    total_cash_out_from_escrow =
                        total_cash_out_from_escrow.saturating_add(payout_to_trader);
                    call_dex_transfer(&quote_ledger, &escrow_id, &trader, payout_to_trader)?;
                }
            }
            i += 1;
        }

        commit_filled_prefix_to_tree(
            &mut bid_tree,
            b_orders,
            b_lvls,
            b_fills,
            b_cnt,
            &mut mkt.active_bids,
        );
        commit_filled_prefix_to_tree(
            &mut ask_tree,
            a_orders,
            a_lvls,
            a_fills,
            a_cnt,
            &mut mkt.active_asks,
        );

        let new_primary_oi = total_bid_opened.saturating_sub(total_ask_closed);
        let sec_vol = mv.saturating_sub(new_primary_oi);
        if sec_vol > 0 {
            let sv_key = mkt_sec_vol_key(mkt.market_idx);
            storage::set_u64(
                sv_key.as_slice(),
                storage::get_u64(sv_key.as_slice()).saturating_add(sec_vol),
            );
        }

        mkt.open_pairs = mkt
            .open_pairs
            .saturating_add(total_bid_opened)
            .saturating_sub(total_ask_closed)
            .saturating_sub(same_trader_annihilated);
        mkt.total_matched_lots = mkt.total_matched_lots.saturating_add(mv);
        mkt.last_clearing_price_bps = clearing_price;
        mkt.void_settle_price_bps = clearing_price;
        mkt.last_match_block = current_block;

        storage::set_u64(
            KEY_LOCKED_ESCROW,
            storage::get_u64(KEY_LOCKED_ESCROW).saturating_sub(total_cash_out_from_escrow),
        );
        Ok(mv)
    })?;

    if matched_vol == 0 {
        if ingested_count > 0 {
            store_tree(mkt.market_idx, true, &bid_tree);
            store_tree(mkt.market_idx, false, &ask_tree);
        }
        mkt.last_match_block = current_block;
        store_market(mkt);
        return Ok(0);
    }

    store_tree(mkt.market_idx, true, &bid_tree);
    store_tree(mkt.market_idx, false, &ask_tree);
    store_market(mkt);

    let net_ret = net_return_bps_from_price(clearing_price);
    let mut ev = [0u8; 40];
    ev[0..8].copy_from_slice(&current_block.to_be_bytes());
    ev[8..16].copy_from_slice(&clearing_price.to_be_bytes());
    ev[16..24].copy_from_slice(&net_ret.to_be_bytes());
    ev[24..32].copy_from_slice(&matched_vol.to_be_bytes());
    ev[32..40].copy_from_slice(&mkt.open_pairs.to_be_bytes());
    events::emit(&[EV_BET_MARKET_MATCHED, mkt.event_id], &ev);

    Ok(matched_vol)
}

fn handle_match_market(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let event_id = args.bytes32(0).ok_or(-3)?;
    let mut mkt = load_market_by_event(&event_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    let current_block = context::block_number();
    if mkt.explicit_match_set == 1 && mkt.explicit_match_block == current_block {
        return Err(ERR_ALREADY_EXECUTED_IN_BLOCK);
    }
    mkt.explicit_match_set = 1;
    mkt.explicit_match_block = current_block;
    let vol = settle_market_prior_cohorts(&mut mkt, current_block)?;
    store_market(&mkt);
    ret::write_u64_word(vol);
    Ok(())
}

fn handle_match_all_markets(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let current_block = context::block_number();
    let total_mkts = storage::get_u64(KEY_MARKET_COUNT) as u16;
    let mut total_vol = 0u64;
    let mut idx = 1u16;
    while idx <= total_mkts {
        if let Some(mut mkt) = load_market(idx) {
            if mkt.status == MKT_ACTIVE {
                let v = settle_market_prior_cohorts(&mut mkt, current_block)?;
                total_vol = total_vol.saturating_add(v);
            }
        }
        idx += 1;
    }
    ret::write_u64_word(total_vol);
    Ok(())
}



fn compute_policy_settlement_payout(mkt: &MarketState, pos: &TraderPosition) -> u64 {
    if mkt.is_void != 0 {
        let vpx = mkt.void_settle_price_bps.clamp(PRICE_MIN_BPS, PRICE_MAX_BPS);
        return pos.long_lots * vpx + pos.short_lots * (LOT_PAYOUT_UNITS - vpx);
    }
    let pay_bps = (mkt.settled_payout_bps as u64).min(LOT_PAYOUT_UNITS);
    pos.long_lots * pay_bps + pos.short_lots * (LOT_PAYOUT_UNITS - pay_bps)
}

fn settle_policy_internal(
    mkt: &mut MarketState,
    is_void: u8,
    final_payout_bps: u64,
) -> Result<u64, i32> {
    if mkt.status == MKT_SETTLED {
        return Ok(mkt.total_settled_payout);
    }
    let clamped_payout = final_payout_bps.min(LOT_PAYOUT_UNITS) as u16;
    let quote_ledger = storage::get_address(KEY_QUOTE_LEDGER).ok_or(-10)?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;

    // 1. Refund all unfilled Pending orders
    let mut guard = 0usize;
    while mkt.pending_head != NONE_ORD && guard < MAX_PENDING_PER_MARKET {
        let Some(mut ord) = load_order(mkt.pending_head) else {
            break;
        };
        let _ = unlink_and_refund_single_order(mkt, &mut ord, &quote_ledger, &escrow_id)?;
        guard += 1;
    }

    // 2. Refund all unfilled Resting Bid & Ask orders
    for is_bid in [true, false] {
        let mut ord_guard = 0usize;
        loop {
            let tree = load_tree(mkt.market_idx, is_bid);
            if tree.best_head == NONE_LVL || ord_guard >= MAX_ACTIVE_ORDERS_PER_SIDE {
                break;
            }
            let head_oid = tree.node(tree.best_head).head_order_id;
            let Some(mut ord) = load_order(head_oid) else {
                break;
            };
            let _ = unlink_and_refund_single_order(mkt, &mut ord, &quote_ledger, &escrow_id)?;
            ord_guard += 1;
        }
    }

    mkt.status = MKT_SETTLED;
    mkt.is_void = is_void;
    mkt.settled_payout_bps = if is_void != 0 { 0 } else { clamped_payout };
    if mkt.void_settle_price_bps == 0 {
        mkt.void_settle_price_bps = mkt.oracle_prob_bps.clamp(PRICE_MIN_BPS, PRICE_MAX_BPS);
    }

    // 3. Auto-push exact Binary or Proportional Linear-Ramp statutory reserve splits!
    let push_limit = mkt.trader_count.min(MAX_AUTO_PUSH_SETTLE);
    let mut t_idx = 0u64;
    let mut distributed = 0u64;
    while t_idx < push_limit {
        if let Some(trader) = storage::get_address(mkt_trader_idx_key(mkt.market_idx, t_idx).as_slice())
        {
            let mut pos = load_position(mkt.market_idx, &trader);
            if pos.settled_claimed == 0 {
                let annih = pos.long_lots.min(pos.short_lots);
                let mut total_pay = 0u64;
                if annih > 0 {
                    pos.long_lots -= annih;
                    pos.short_lots -= annih;
                    mkt.open_pairs = mkt.open_pairs.saturating_sub(annih);
                    total_pay = total_pay.saturating_add(annih * LOT_PAYOUT_UNITS);
                }

                let win_pay = compute_policy_settlement_payout(mkt, &pos);
                pos.long_lots = 0;
                pos.short_lots = 0;
                pos.settled_claimed = 1;
                total_pay = total_pay.saturating_add(win_pay);
                pos.realized_proceeds_units = pos.realized_proceeds_units.saturating_add(total_pay);
                store_position(mkt.market_idx, &trader, &pos);

                if total_pay > 0 {
                    storage::set_u64(
                        KEY_LOCKED_ESCROW,
                        storage::get_u64(KEY_LOCKED_ESCROW).saturating_sub(total_pay),
                    );
                    call_dex_transfer(&quote_ledger, &escrow_id, &trader, total_pay)?;
                    distributed = distributed.saturating_add(total_pay);

                    let mut ev = [0u8; 16];
                    ev[0..8].copy_from_slice(&(mkt.settled_payout_bps as u64).to_be_bytes());
                    ev[8..16].copy_from_slice(&total_pay.to_be_bytes());
                    events::emit(
                        &[EV_INDEMNITY_PAID, mkt.event_id, addr_topic(&trader)],
                        &ev,
                    );
                }
            }
        }
        t_idx += 1;
    }

    if mkt.trader_count <= MAX_AUTO_PUSH_SETTLE {
        mkt.open_pairs = 0;
    }
    mkt.total_settled_payout = mkt.total_settled_payout.saturating_add(distributed);
    store_market(mkt);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(mkt.settled_payout_bps as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&distributed.to_be_bytes());
    ev[16..24].copy_from_slice(&context::block_number().to_be_bytes());
    events::emit(&[EV_POLICY_SETTLED, mkt.event_id], &ev);

    Ok(distributed)
}

fn handle_settle_policy_market(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let mut mkt = load_market_by_event(&peril_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    if mkt.status == MKT_SETTLED {
        ret::write_u64_word(mkt.total_settled_payout);
        return Ok(());
    }
    let ver = query_oracle_verification(&mkt.oracle_addr, &peril_id)?;
    if ver.status != ORACLE_STATUS_FINALIZED {
        return Err(ERR_ORACLE_NOT_FINALIZED);
    }
    let paid = settle_policy_internal(&mut mkt, ver.is_void, ver.final_payout_bps)?;
    ret::write_u64_word(paid);
    Ok(())
}

fn handle_claim_indemnity(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let mut mkt = load_market_by_event(&peril_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    if mkt.status != MKT_SETTLED {
        let ver = query_oracle_verification(&mkt.oracle_addr, &peril_id)?;
        if ver.status != ORACLE_STATUS_FINALIZED {
            return Err(ERR_ORACLE_NOT_FINALIZED);
        }
        let _ = settle_policy_internal(&mut mkt, ver.is_void, ver.final_payout_bps)?;
    }

    let mut pos = load_position(mkt.market_idx, &caller);
    if pos.settled_claimed == 1 {
        ret::write_u64_word(0);
        return Ok(());
    }

    let annih = pos.long_lots.min(pos.short_lots);
    let mut total_pay = 0u64;
    if annih > 0 {
        pos.long_lots -= annih;
        pos.short_lots -= annih;
        total_pay = total_pay.saturating_add(annih * LOT_PAYOUT_UNITS);
    }
    total_pay = total_pay.saturating_add(compute_policy_settlement_payout(&mkt, &pos));
    pos.long_lots = 0;
    pos.short_lots = 0;
    pos.settled_claimed = 1;
    pos.realized_proceeds_units = pos.realized_proceeds_units.saturating_add(total_pay);
    store_position(mkt.market_idx, &caller, &pos);

    if total_pay > 0 {
        let quote_ledger = storage::get_address(KEY_QUOTE_LEDGER).ok_or(-10)?;
        let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;
        storage::set_u64(
            KEY_LOCKED_ESCROW,
            storage::get_u64(KEY_LOCKED_ESCROW).saturating_sub(total_pay),
        );
        call_dex_transfer(&quote_ledger, &escrow_id, &caller, total_pay)?;
        mkt.total_settled_payout = mkt.total_settled_payout.saturating_add(total_pay);
        store_market(&mkt);
    }
    ret::write_u64_word(total_pay);
    Ok(())
}

fn encode_policy_summary_row(mkt: &MarketState, out: &mut [u8]) -> usize {
    let ver_opt = query_oracle_verification(&mkt.oracle_addr, &mkt.event_id).ok();
    let (live_haz, live_seq, ora_status, p_mode, m_kind, dir, cutoff_blk, end_blk, att_v, exh_v) =
        if let Some(ver) = ver_opt {
            (
                ver.current_hazard_bps,
                ver.telemetry_seq,
                ver.status,
                ver.payout_mode,
                ver.metric_kind,
                ver.direction,
                ver.trading_cutoff_block,
                ver.coverage_end_block,
                ver.attach_val,
                ver.exhaust_val,
            )
        } else {
            (
                mkt.oracle_prob_bps,
                mkt.oracle_prob_seq,
                ORACLE_STATUS_ACTIVE,
                1,
                1,
                1,
                0,
                0,
                0,
                0,
            )
        };

    let bid_tree = load_tree(mkt.market_idx, true);
    let ask_tree = load_tree(mkt.market_idx, false);
    let best_bid = if bid_tree.best_head != NONE_LVL {
        bid_tree.node(bid_tree.best_head).price
    } else {
        0
    };
    let best_ask = if ask_tree.best_head != NONE_LVL {
        ask_tree.node(ask_tree.best_head).price
    } else {
        0
    };

    out[0..2].copy_from_slice(&mkt.market_idx.to_be_bytes());
    out[2] = mkt.status;
    out[3] = mkt.is_void;
    out[4] = mkt.oracle_reporter_count;
    out[5] = mkt.oracle_quorum_m;
    out[6] = ora_status;
    out[7] = p_mode;
    out[8..40].copy_from_slice(&mkt.event_id);
    out[40..60].copy_from_slice(&mkt.oracle_addr);
    out[60] = m_kind;
    out[61] = dir;
    out[62..64].copy_from_slice(&mkt.settled_payout_bps.to_be_bytes());
    out[64..72].copy_from_slice(&live_haz.to_be_bytes());
    out[72..80].copy_from_slice(&net_return_bps_from_price(live_haz).to_be_bytes());
    out[80..88].copy_from_slice(&live_seq.to_be_bytes());
    out[88..96].copy_from_slice(&best_bid.to_be_bytes());
    out[96..104].copy_from_slice(&best_ask.to_be_bytes());
    out[104..112].copy_from_slice(&mkt.last_clearing_price_bps.to_be_bytes());
    out[112..120].copy_from_slice(&mkt.open_pairs.to_be_bytes());
    out[120..128].copy_from_slice(&mkt.resting_escrow_units.to_be_bytes());
    out[128..136].copy_from_slice(&mkt.total_matched_lots.to_be_bytes());
    out[136..144].copy_from_slice(&mkt.total_settled_payout.to_be_bytes());
    out[144..152].copy_from_slice(&mkt.pending_count.to_be_bytes());
    out[152..160].copy_from_slice(&mkt.last_match_block.to_be_bytes());
    out[160..168].copy_from_slice(&cutoff_blk.to_be_bytes());
    out[168..176].copy_from_slice(&end_blk.to_be_bytes());
    out[176..184].copy_from_slice(&(att_v as u64).to_be_bytes());
    out[184..192].copy_from_slice(&(exh_v as u64).to_be_bytes());
    POLICY_SUMMARY_ROW_BYTES
}

fn handle_get_policies_overview(_args: &CalldataReader) -> Result<(), i32> {
    let total = storage::get_u64(KEY_MARKET_COUNT) as u16;
    let locked = storage::get_u64(KEY_LOCKED_ESCROW);
    let ord_seq = storage::get_u64(KEY_ORDER_SEQ);

    with_view_scratch(|out| {
        out[0..8].copy_from_slice(&(total as u64).to_be_bytes());
        out[8..16].copy_from_slice(&locked.to_be_bytes());
        out[16..24].copy_from_slice(&ord_seq.to_be_bytes());
        out[24..32].copy_from_slice(&context::block_number().to_be_bytes());
        let mut pos = 32usize;
        let mut idx = 1u16;
        while idx <= total && pos + POLICY_SUMMARY_ROW_BYTES <= out.len() {
            if let Some(mkt) = load_market(idx) {
                pos += encode_policy_summary_row(&mkt, &mut out[pos..]);
            }
            idx += 1;
        }
        ret::write_abi_bytes(&out[..pos]);
    });
    Ok(())
}

fn handle_get_policy_snapshot(args: &CalldataReader) -> Result<(), i32> {
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let Some(mkt) = load_market_by_event(&peril_id) else {
        ret::write_abi_bytes(&[]);
        return Ok(());
    };

    let bid_tree = load_tree(mkt.market_idx, true);
    let ask_tree = load_tree(mkt.market_idx, false);

    with_view_scratch(|out| {
        let mut pos = encode_policy_summary_row(&mkt, out);
        let mut b_cnt = 0u16;
        let b_cnt_off = pos;
        pos += 4;
        let p_cnt_off = pos;
        pos += 4;

        let mut b_sec = [(0u64, 0u64); 24];
        let mut a_sec = [(0u64, 0u64); 24];

        let mut cur = bid_tree.best_head;
        while cur != NONE_LVL && b_cnt < 24 && pos + 32 <= out.len() {
            let n = bid_tree.node(cur);
            let (_nt_q, tk_q, cl_q) = level_qty_breakdown(n.head_order_id);
            b_sec[b_cnt as usize] = (cl_q, tk_q);
            out[pos..pos + 8].copy_from_slice(&n.price.to_be_bytes());
            out[pos + 8..pos + 16].copy_from_slice(&net_return_bps_from_price(n.price).to_be_bytes());
            out[pos + 16..pos + 24].copy_from_slice(&n.total_qty.to_be_bytes());
            out[pos + 24..pos + 32].copy_from_slice(&(n.order_count as u64).to_be_bytes());
            pos += 32;
            b_cnt += 1;
            cur = n.next_worse;
        }

        let mut a_cnt = 0u16;
        let mut acur = ask_tree.best_head;
        while acur != NONE_LVL && a_cnt < 24 && pos + 32 <= out.len() {
            let n = ask_tree.node(acur);
            let (_nt_q, tk_q, cl_q) = level_qty_breakdown(n.head_order_id);
            a_sec[a_cnt as usize] = (cl_q, tk_q);
            out[pos..pos + 8].copy_from_slice(&n.price.to_be_bytes());
            out[pos + 8..pos + 16].copy_from_slice(&net_return_bps_from_price(n.price).to_be_bytes());
            out[pos + 16..pos + 24].copy_from_slice(&n.total_qty.to_be_bytes());
            out[pos + 24..pos + 32].copy_from_slice(&(n.order_count as u64).to_be_bytes());
            pos += 32;
            a_cnt += 1;
            acur = n.next_worse;
        }

        let mut p_cnt = 0u16;
        let mut p_oid = mkt.pending_head;
        while p_oid != NONE_ORD && p_cnt < 32 && pos + 56 <= out.len() {
            let Some(ord) = load_order(p_oid) else {
                break;
            };
            let ord_kind = if ord.rem_close_qty > 0 {
                ORDER_MODE_CLOSE_ONLY
            } else if ord.is_takeover != 0 {
                ORDER_MODE_TAKEOVER
            } else {
                ORDER_MODE_PRIMARY
            };
            out[pos..pos + 8].copy_from_slice(&ord.order_id.to_be_bytes());
            out[pos + 8..pos + 28].copy_from_slice(&ord.trader);
            out[pos + 28] = ord.side;
            out[pos + 29..pos + 32].copy_from_slice(&[ord_kind, 0, 0]);
            out[pos + 32..pos + 40].copy_from_slice(&ord.price_bps.to_be_bytes());
            out[pos + 40..pos + 48].copy_from_slice(&ord.rem_qty.to_be_bytes());
            out[pos + 48..pos + 56].copy_from_slice(&ord.block_number.to_be_bytes());
            pos += 56;
            p_cnt += 1;
            p_oid = ord.next_order_id;
        }

        // Backward-compatible Secondary & Live-Cat Depth Trailer:
        // `[bid_close_lots: u64, bid_takeover_lots: u64] * b_cnt`
        // `[ask_close_lots: u64, ask_takeover_lots: u64] * a_cnt`
        // `[secondary_matched_lots: u64]`
        let trailer_bytes = 16 * ((b_cnt as usize) + (a_cnt as usize)) + 8;
        if pos + trailer_bytes <= out.len() {
            let mut bi = 0usize;
            while bi < (b_cnt as usize) {
                out[pos..pos + 8].copy_from_slice(&b_sec[bi].0.to_be_bytes());
                out[pos + 8..pos + 16].copy_from_slice(&b_sec[bi].1.to_be_bytes());
                pos += 16;
                bi += 1;
            }
            let mut ai = 0usize;
            while ai < (a_cnt as usize) {
                out[pos..pos + 8].copy_from_slice(&a_sec[ai].0.to_be_bytes());
                out[pos + 8..pos + 16].copy_from_slice(&a_sec[ai].1.to_be_bytes());
                pos += 16;
                ai += 1;
            }
            let sec_vol = storage::get_u64(mkt_sec_vol_key(mkt.market_idx).as_slice());
            out[pos..pos + 8].copy_from_slice(&sec_vol.to_be_bytes());
            pos += 8;
        }

        out[b_cnt_off..b_cnt_off + 2].copy_from_slice(&b_cnt.to_be_bytes());
        out[b_cnt_off + 2..b_cnt_off + 4].copy_from_slice(&a_cnt.to_be_bytes());
        out[p_cnt_off..p_cnt_off + 2].copy_from_slice(&p_cnt.to_be_bytes());
        ret::write_abi_bytes(&out[..pos]);
    });
    Ok(())
}

fn handle_get_account_portfolio(args: &CalldataReader) -> Result<(), i32> {
    let trader = args.address(0).ok_or(-3)?;
    let total_mkts = storage::get_u64(KEY_MARKET_COUNT) as u16;
    let quote_ledger = storage::get_address(KEY_QUOTE_LEDGER).unwrap_or([0u8; 20]);
    let wallet_bal = if quote_ledger != [0u8; 20] && trader != [0u8; 20] {
        call_balance_of(&quote_ledger, &trader).unwrap_or(0)
    } else {
        0
    };

    with_view_scratch(|out| {
        out[0..8].copy_from_slice(&wallet_bal.to_be_bytes());
        let cnt_pos = 8usize;
        let ord_cnt_pos = 10usize;
        let mut pos = 16usize;

        let mut p_rows = 0u16;
        let mut m_idx = 1u16;
        while m_idx <= total_mkts && pos + 104 <= out.len() {
            if let Some(mkt) = load_market(m_idx) {
                let tp = load_position(m_idx, &trader);
                if tp.long_lots > 0
                    || tp.reserved_long_lots > 0
                    || tp.short_lots > 0
                    || tp.reserved_short_lots > 0
                    || tp.realized_proceeds_units > 0
                {
                    out[pos..pos + 32].copy_from_slice(&mkt.event_id);
                    out[pos + 32..pos + 34].copy_from_slice(&m_idx.to_be_bytes());
                    out[pos + 34] = mkt.status;
                    out[pos + 35] = mkt.is_void;
                    out[pos + 36..pos + 38].copy_from_slice(&mkt.settled_payout_bps.to_be_bytes());
                    out[pos + 38..pos + 40].copy_from_slice(&[0, 0]);
                    let mut pb = [0u8; POSITION_RECORD_BYTES];
                    let _ = storage::get_into(position_key(m_idx, &trader).as_slice(), &mut pb);
                    out[pos + 40..pos + 104].copy_from_slice(&pb);
                    pos += 104;
                    p_rows += 1;
                }
            }
            m_idx += 1;
        }

        let ord_seq = storage::get_u64(KEY_ORDER_SEQ);
        let min_oid = ord_seq.saturating_sub(256) + 1;
        let mut o_rows = 0u16;
        let mut oid = ord_seq;
        while oid >= min_oid && oid > 0 && o_rows < 32 && pos + 88 <= out.len() {
            if let Some(ord) = load_order(oid) {
                if ord.trader == trader
                    && (ord.status == STATUS_PENDING || ord.status == STATUS_ACTIVE)
                    && ord.rem_qty > 0
                {
                    let ev_id = load_market(ord.market_idx)
                        .map(|m| m.event_id)
                        .unwrap_or([0u8; 32]);
                    out[pos..pos + 32].copy_from_slice(&ev_id);
                    out[pos + 32..pos + 40].copy_from_slice(&ord.order_id.to_be_bytes());
                    out[pos + 40] = ord.side;
                    out[pos + 41] = ord.status;
                    out[pos + 42..pos + 48].copy_from_slice(&[ord.is_takeover, 0, 0, 0, 0, 0]);
                    out[pos + 48..pos + 56].copy_from_slice(&ord.price_bps.to_be_bytes());
                    out[pos + 56..pos + 64].copy_from_slice(&ord.orig_qty.to_be_bytes());
                    out[pos + 64..pos + 72].copy_from_slice(&ord.rem_qty.to_be_bytes());
                    out[pos + 72..pos + 80].copy_from_slice(&ord.rem_close_qty.to_be_bytes());
                    out[pos + 80..pos + 88].copy_from_slice(&ord.escrowed_units.to_be_bytes());
                    pos += 88;
                    o_rows += 1;
                }
            }
            if oid == 1 {
                break;
            }
            oid -= 1;
        }

        out[cnt_pos..cnt_pos + 2].copy_from_slice(&p_rows.to_be_bytes());
        out[ord_cnt_pos..ord_cnt_pos + 2].copy_from_slice(&o_rows.to_be_bytes());
        ret::write_abi_bytes(&out[..pos]);
    });
    Ok(())
}

fn handle_get_position(args: &CalldataReader) -> Result<(), i32> {
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let trader = args.address(1).ok_or(-3)?;
    let Some(mkt) = load_market_by_event(&peril_id) else {
        ret::write_abi_bytes(&[0u8; POSITION_RECORD_BYTES]);
        return Ok(());
    };
    let pos = load_position(mkt.market_idx, &trader);
    let mut b = [0u8; POSITION_RECORD_BYTES];
    b[0..8].copy_from_slice(&pos.long_lots.to_be_bytes());
    b[8..16].copy_from_slice(&pos.reserved_long_lots.to_be_bytes());
    b[16..24].copy_from_slice(&pos.short_lots.to_be_bytes());
    b[24..32].copy_from_slice(&pos.reserved_short_lots.to_be_bytes());
    b[32..40].copy_from_slice(&pos.long_cost_units.to_be_bytes());
    b[40..48].copy_from_slice(&pos.short_liab_units.to_be_bytes());
    b[48..56].copy_from_slice(&pos.realized_proceeds_units.to_be_bytes());
    b[56] = pos.settled_claimed;
    ret::write_abi_bytes(&b);
    Ok(())
}

fn handle_get_order(args: &CalldataReader) -> Result<(), i32> {
    let oid = args.u64(0).ok_or(-3)?;
    let Some(_ord) = load_order(oid) else {
        ret::write_abi_bytes(&[]);
        return Ok(());
    };
    let mut b = [0u8; ORDER_RECORD_BYTES];
    let _ = storage::get_into(order_key(oid).as_slice(), &mut b);
    ret::write_abi_bytes(&b);
    Ok(())
}

fn handle_market_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_MARKET_COUNT));
    Ok(())
}

fn handle_order_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_ORDER_SEQ));
    Ok(())
}

fn handle_locked_escrow_units(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_LOCKED_ESCROW));
    Ok(())
}

fn handle_quote_ledger(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_QUOTE_LEDGER).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_escrow_identity(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_ESCROW_ID).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_identity_registry(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_REGISTRY).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_hfs_registry(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]));
    Ok(())
}

// ============================================================================
// Deterministic `int8` 1D-CNN Multi-Peril Synoptic Scorer (`host_matmul_i8_acc32` + `patch_slice`)
// ============================================================================
//
// Per-market circular 12-frame × 4-channel synoptic ring buffer (`wi:ml:<peril_id>`, 64B):
//   [write_idx:8 LE][sample_cnt:8 LE][frames: 12 * 4 = 48B (`[press_drop, gust, rain_hr, dry_days]`)]
const ML_SEQ_LEN: usize = 12;
const ML_IN_CH: usize = 4;
const ML_K_LEN: usize = 3;
const ML_OUT_CH: usize = 4;
const ML_RING_HDR: usize = 16;
const ML_RING_TOTAL: usize = ML_RING_HDR + ML_SEQ_LEN * ML_IN_CH; // 64 bytes

static WI_CONV_W: [i8; (ML_K_LEN * ML_IN_CH) * ML_OUT_CH] = [
    // Ch0: Typhoon barometric + wind surge, Ch1: Flash-flood rain accumulation,
    // Ch2: Sustained drought heat,          Ch3: Compound cyclone + rain interaction
    12,  2, -4,  8,   10,  1, -3,  6,    2, 14, -6,  9,   -4, -6, 15, -5,
    14,  3, -4, 10,   12,  2, -3,  8,    3, 15, -6, 11,   -4, -6, 16, -5,
    18,  4, -5, 13,   15,  3, -4, 10,    4, 18, -7, 13,   -5, -7, 18, -6,
];
static WI_CONV_B: [i32; ML_OUT_CH] = [-120, -100, -140, -160];

// Pooled `4` conv channels -> `1` composite hazard logit (`100..=9900` bps)
static WI_HEAD_W: [i8; 4] = [26, 24, 22, 30];
static WI_HEAD_B: [i32; 1] = [100];

fn ml_ring_key(peril_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"wi:ml:").push(peril_id)
}

fn eval_synoptic_1d_cnn(ring64: &[u8; ML_RING_TOTAL]) -> Result<u64, i32> {
    let mut w_b = [0u8; 8];
    w_b.copy_from_slice(&ring64[0..8]);
    let write_idx = (u64::from_le_bytes(w_b) as usize) % ML_SEQ_LEN;

    // Unroll chronological 12-frame sequence `[oldest .. newest]` into `seq_i8`
    let mut seq_i8 = [0i8; ML_SEQ_LEN * ML_IN_CH];
    let mut step = 0usize;
    while step < ML_SEQ_LEN {
        let slot = (write_idx + step) % ML_SEQ_LEN;
        let src_off = ML_RING_HDR + slot * ML_IN_CH;
        let dst_off = step * ML_IN_CH;
        let mut c = 0usize;
        while c < ML_IN_CH {
            seq_i8[dst_off + c] = (ring64[src_off + c].min(127)) as i8;
            c += 1;
        }
        step += 1;
    }

    const OUT_LEN: usize = ML_SEQ_LEN - ML_K_LEN + 1; // 10
    let mut conv_out = [0i8; OUT_LEN * ML_OUT_CH];
    let mut col_scratch = [0i8; OUT_LEN * (ML_K_LEN * ML_IN_CH)];
    let mut acc_scratch = [0i32; OUT_LEN * ML_OUT_CH];
    hps_sdk::ml::conv1d_valid_i8_relu(
        &seq_i8,
        ML_SEQ_LEN,
        ML_IN_CH,
        ML_K_LEN,
        ML_OUT_CH,
        &WI_CONV_W,
        &WI_CONV_B,
        1,
        5,
        0,
        &mut col_scratch,
        &mut acc_scratch,
        &mut conv_out,
    )?;

    // Max-pool over the 10 temporal steps per filter channel
    let mut pooled = [0i8; ML_OUT_CH];
    let mut t = 0usize;
    while t < OUT_LEN {
        let mut c = 0usize;
        while c < ML_OUT_CH {
            let v = conv_out[t * ML_OUT_CH + c];
            if v > pooled[c] {
                pooled[c] = v;
            }
            c += 1;
        }
        t += 1;
    }

    let mut logit = [0i32; 1];
    hps_sdk::ml::matmul_i8_acc32(&pooled, &WI_HEAD_W, Some(&WI_HEAD_B), 1, ML_OUT_CH, 1, &mut logit)?;
    let raw_bps = (logit[0].max(100) as u64).min(9_900);
    Ok(raw_bps)
}

fn handle_push_synoptic_telemetry(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let press_hpa = args.u64(1).ok_or(-3)?;
    let gust_kmh = args.u64(2).ok_or(-3)?;
    let rain_mm_hr = args.u64(3).ok_or(-3)?;
    let dry_days = args.u64(4).ok_or(-3)?;

    let p_drop_q = 1013u64.saturating_sub(press_hpa).min(127) as u8;
    let gust_q = (gust_kmh / 2).min(127) as u8;
    let rain_q = rain_mm_hr.min(127) as u8;
    let dry_q = (dry_days * 2).min(127) as u8;
    let frame = [p_drop_q, gust_q, rain_q, dry_q];

    let rk = ml_ring_key(&peril_id);
    let mut hdr = [0u8; ML_RING_HDR];
    if storage::get_slice(rk.as_slice(), 0, &mut hdr).is_none() {
        let mut init_ring = [0u8; ML_RING_TOTAL];
        init_ring[0..8].copy_from_slice(&1u64.to_le_bytes());
        init_ring[8..16].copy_from_slice(&1u64.to_le_bytes());
        init_ring[ML_RING_HDR..ML_RING_HDR + 4].copy_from_slice(&frame);
        storage::set(rk.as_slice(), &init_ring);
        let bps = eval_synoptic_1d_cnn(&init_ring)?;
        ret::write_u64_word(bps);
        return Ok(());
    }

    let mut wb = [0u8; 8];
    let mut cb = [0u8; 8];
    wb.copy_from_slice(&hdr[0..8]);
    cb.copy_from_slice(&hdr[8..16]);
    let w_idx = (u64::from_le_bytes(wb) as usize) % ML_SEQ_LEN;
    let cnt = u64::from_le_bytes(cb).saturating_add(1);
    let next_w = ((w_idx + 1) % ML_SEQ_LEN) as u64;

    let mut new_hdr = [0u8; ML_RING_HDR];
    new_hdr[0..8].copy_from_slice(&next_w.to_le_bytes());
    new_hdr[8..16].copy_from_slice(&cnt.to_le_bytes());
    storage::patch_slice(rk.as_slice(), 0, &new_hdr)?;
    storage::patch_slice(rk.as_slice(), ML_RING_HDR + w_idx * ML_IN_CH, &frame)?;

    let mut full_ring = [0u8; ML_RING_TOTAL];
    let _ = storage::get_slice(rk.as_slice(), 0, &mut full_ring);
    let bps = eval_synoptic_1d_cnn(&full_ring)?;
    ret::write_u64_word(bps);
    Ok(())
}

fn handle_get_ml_hazard_score(args: &CalldataReader) -> Result<(), i32> {
    let peril_id = args.bytes32(0).ok_or(-3)?;
    let rk = ml_ring_key(&peril_id);
    let mut full_ring = [0u8; ML_RING_TOTAL];
    if storage::get_slice(rk.as_slice(), 0, &mut full_ring).is_none() {
        ret::write_u64_word(0);
        return Ok(());
    }
    let bps = eval_synoptic_1d_cnn(&full_ring)?;
    ret::write_u64_word(bps);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::keccak::keccak256;
    use hps_sdk::mock;

    const REG_ADDR: [u8; 20] = [0x11; 20];
    const HFS_REG: [u8; 20] = [0x12; 20];
    const QUOTE_LED: [u8; 20] = [0x22; 20];
    const ESCROW_ID: [u8; 20] = [0x33; 20];
    const ORACLE_ADDR: [u8; 20] = [0x44; 20];
    const BAD_ORACLE: [u8; 20] = [0x45; 20];
    const INS_EXCH: [u8; 20] = [0x55; 20];

    const FARMER_BUYER: [u8; 20] = [0x61; 20];
    const INSURER_SYNDICATE: [u8; 20] = [0x62; 20];
    const REINSURER_DESK: [u8; 20] = [0x63; 20];

    const ORACLE_CODE_HASH: [u8; 32] = [0xAB; 32];

    fn mock_registry(cd: &[u8]) -> i32 {
        if cd.len() >= 36 && cd[0..4] == selector("isValidIdentity(address)") {
            ret::write_bool(true);
            return 32;
        }
        -1
    }

    fn mock_hfs_reg(cd: &[u8]) -> i32 {
        if cd.len() >= 68 && cd[0..4] == selector("allowedAbiVersion(bytes32,bytes32)") {
            let mut ch = [0u8; 32];
            ch.copy_from_slice(&cd[36..68]);
            ret::write_u64_word(if ch == ORACLE_CODE_HASH { 1 } else { 0 });
            return 32;
        }
        -1
    }

    fn mock_ledger(cd: &[u8]) -> i32 {
        if cd.len() >= 100 && cd[0..4] == selector("dexTransfer(address,address,uint64)") {
            let mut from = [0u8; 20];
            let mut to = [0u8; 20];
            from.copy_from_slice(&cd[16..36]);
            to.copy_from_slice(&cd[48..68]);
            let amt = read_u64_be(cd, 92);
            let fk = KeyBuilder::<32>::new().push(b"bal:").push(&from);
            let tk = KeyBuilder::<32>::new().push(b"bal:").push(&to);
            let fb = storage::get_u64(fk.as_slice());
            if fb < amt {
                return -20;
            }
            storage::set_u64(fk.as_slice(), fb - amt);
            storage::set_u64(tk.as_slice(), storage::get_u64(tk.as_slice()) + amt);
            ret::write_bool(true);
            return 32;
        }
        if cd.len() >= 36 && cd[0..4] == selector("balanceOf(address)") {
            let mut who = [0u8; 20];
            who.copy_from_slice(&cd[16..36]);
            let k = KeyBuilder::<32>::new().push(b"bal:").push(&who);
            ret::write_u64_word(storage::get_u64(k.as_slice()));
            return 32;
        }
        if cd.len() >= 68 && cd[0..4] == selector("mint(address,uint64)") {
            let mut who = [0u8; 20];
            who.copy_from_slice(&cd[16..36]);
            let amt = read_u64_be(cd, 60);
            let k = KeyBuilder::<32>::new().push(b"bal:").push(&who);
            storage::set_u64(k.as_slice(), storage::get_u64(k.as_slice()) + amt);
            ret::write_bool(true);
            return 32;
        }
        -1
    }

    fn set_mock_peril(
        status: u8,
        haz_bps: u64,
        cutoff_blk: u64,
        end_blk: u64,
        payout_mode: u8,
        final_payout_bps: u64,
    ) {
        let mut v = [0u8; ORACLE_VER_BYTES];
        v[0] = 1;
        v[1] = status;
        v[2] = 5;
        v[3] = 3;
        v[4] = 1;
        v[5] = 1;
        v[6] = payout_mode;
        v[7] = 0;
        v[8..16].copy_from_slice(&haz_bps.to_be_bytes());
        v[16..24].copy_from_slice(&1u64.to_be_bytes());
        v[24..32].copy_from_slice(&cutoff_blk.to_be_bytes());
        v[32..40].copy_from_slice(&end_blk.to_be_bytes());
        v[48..56].copy_from_slice(&10_000_000u64.to_be_bytes());
        v[56..64].copy_from_slice(&8_000u64.to_be_bytes());
        v[64..72].copy_from_slice(&16_000u64.to_be_bytes());
        v[88..96].copy_from_slice(&final_payout_bps.to_be_bytes());
        let cd = CallEncoder::<256>::new(selector("setMockVer(bytes)"))
            .push_u64(32)
            .push_dynamic_bytes_tail(&v);
        mock::transact_as(ESCROW_ID, ORACLE_ADDR, cd.as_slice()).unwrap();
    }

    fn mock_oracle(cd: &[u8]) -> i32 {
        if cd.len() >= 68 + ORACLE_VER_BYTES && cd[0..4] == selector("setMockVer(bytes)") {
            storage::set(b"mock:ver", &cd[68..68 + ORACLE_VER_BYTES]);
            ret::write_bool(true);
            return 32;
        }
        if cd.len() >= 36 && cd[0..4] == selector("getPerilVerification(bytes32)") {
            let mut v = [0u8; ORACLE_VER_BYTES];
            let _ = storage::get_into(b"mock:ver", &mut v);
            ret::write_abi_bytes(&v);
            return (64 + ORACLE_VER_BYTES) as i32;
        }
        -1
    }

    fn bal(who: [u8; 20]) -> u64 {
        let cd = CallEncoder::<64>::new(selector("balanceOf(address)")).push_address(&who);
        let r = mock::transact_as(who, QUOTE_LED, cd.as_slice()).unwrap();
        read_u64_be(&r, 24)
    }

    fn mint(who: [u8; 20], amt: u64) {
        let cd = CallEncoder::<96>::new(selector("mint(address,uint64)"))
            .push_address(&who)
            .push_u64(amt);
        mock::transact_as(who, QUOTE_LED, cd.as_slice()).unwrap();
    }

    #[test]
    fn test_underwriting_reinsurance_cutoff_and_proportional_linear_ramp_settlement() {
        mock::reset();
        mock::set_self_address(INS_EXCH);
        mock::register_hps(REG_ADDR, mock_registry);
        mock::register_hps(HFS_REG, mock_hfs_reg);
        mock::register_hps(QUOTE_LED, mock_ledger);
        mock::register_hps_with_code_hash(ORACLE_ADDR, ORACLE_CODE_HASH, mock_oracle);
        mock::register_hps_with_code_hash(BAD_ORACLE, [0x99; 32], mock_oracle);
        mock::register_hps(INS_EXCH, dispatch_calldata);

        mint(ESCROW_ID, 200_000_000);

        mock::set_block_number(10);
        let init_cd = CallEncoder::<160>::new(selector(
            "initialize(address,address,address,address)",
        ))
        .push_address(&REG_ADDR)
        .push_address(&HFS_REG)
        .push_address(&QUOTE_LED)
        .push_address(&ESCROW_ID);
        mock::transact_as(ESCROW_ID, INS_EXCH, init_cd.as_slice()).unwrap();

        // Claim $2,500.00 (25_000_000 units) demo treasury for Farmer, Insurer, and Reinsurer
        let claim_cd = CallEncoder::<16>::new(selector("claimDemoTreasury()"));
        for u in [FARMER_BUYER, INSURER_SYNDICATE, REINSURER_DESK] {
            mock::transact_as(u, INS_EXCH, claim_cd.as_slice()).unwrap();
            assert_eq!(bal(u), 25_000_000);
        }

        let peril_id = keccak256(b"MEKONG_MONSOON_LINEAR_RAMP_80_160MM");
        set_mock_peril(ORACLE_STATUS_ACTIVE, 800, 40, 50, 2, 0);

        // Reject unverified oracle!
        let bad_list = CallEncoder::<96>::new(selector("listPolicyMarket(bytes32,address)"))
            .push_bytes32(&peril_id)
            .push_address(&BAD_ORACLE);
        assert!(mock::transact_as(INSURER_SYNDICATE, INS_EXCH, bad_list.as_slice()).is_err());

        // List verified WeatherOracle policy market
        let ok_list = CallEncoder::<96>::new(selector("listPolicyMarket(bytes32,address)"))
            .push_bytes32(&peril_id)
            .push_address(&ORACLE_ADDR);
        mock::transact_as(INSURER_SYNDICATE, INS_EXCH, ok_list.as_slice()).unwrap();

        // Block 12:
        // - Insurer underwrites 1,000 lots ($1,000 limit) at min 8.00% (800 bps) -> escrows $920.00 (9,200,000 units)!
        // - Farmer buys 1,000 lots ($1,000 coverage) at max 8.00% (800 bps) -> pays $80.00 premium (800,000 units)!
        mock::set_block_number(12);
        let uw_cd = CallEncoder::<128>::new(selector("underwritePolicy(bytes32,uint64,uint64)"))
            .push_bytes32(&peril_id)
            .push_u64(800)
            .push_u64(1_000);
        mock::transact_as(INSURER_SYNDICATE, INS_EXCH, uw_cd.as_slice()).unwrap();
        assert_eq!(bal(INSURER_SYNDICATE), 25_000_000 - 9_200_000);

        let buy_cd = CallEncoder::<128>::new(selector("buyPolicyCoverage(bytes32,uint64,uint64)"))
            .push_bytes32(&peril_id)
            .push_u64(800)
            .push_u64(1_000);
        mock::transact_as(FARMER_BUYER, INS_EXCH, buy_cd.as_slice()).unwrap();
        assert_eq!(bal(FARMER_BUYER), 25_000_000 - 800_000);

        // Block 13: Clear sealed prior-block cohort -> 1,000 open policy lots ($1,000.00 = 10,000,000 units locked!)
        mock::set_block_number(13);
        let m_cd = CallEncoder::<64>::new(selector("matchPolicyMarket(bytes32)"))
            .push_bytes32(&peril_id);
        mock::transact_as(INSURER_SYNDICATE, INS_EXCH, m_cd.as_slice()).unwrap();

        // Block 20: Storm forms! Hazard jumps from 8% -> 25% (2500 bps).
        // Insurer cedes 400 lots to Reinsurer via `buyReinsurance` at 25.00% (2500 bps) requiring $0 extra cash from Insurer!
        mock::set_block_number(20);
        set_mock_peril(ORACLE_STATUS_ACTIVE, 2_500, 40, 50, 2, 0);
        let bal_ins_before_re = bal(INSURER_SYNDICATE);
        let cede_cd = CallEncoder::<128>::new(selector("buyReinsurance(bytes32,uint64,uint64)"))
            .push_bytes32(&peril_id)
            .push_u64(2_500)
            .push_u64(400);
        mock::transact_as(INSURER_SYNDICATE, INS_EXCH, cede_cd.as_slice()).unwrap();
        // Zero extra fiat deducted from Insurer on reinsurance placement!
        assert_eq!(bal(INSURER_SYNDICATE), bal_ins_before_re);

        // Reinsurer underwrites 400 lots at 25.00% (escrowing 400 * 7500 = 3,000,000 units = $300.00)
        let re_uw = CallEncoder::<128>::new(selector("underwritePolicy(bytes32,uint64,uint64)"))
            .push_bytes32(&peril_id)
            .push_u64(2_500)
            .push_u64(400);
        mock::transact_as(REINSURER_DESK, INS_EXCH, re_uw.as_slice()).unwrap();

        mock::set_block_number(21);
        mock::transact_as(REINSURER_DESK, INS_EXCH, m_cd.as_slice()).unwrap();
        // Insurer receives 400 * (10,000 - 2,500) = $300.00 released reserve back immediately!
        assert_eq!(bal(INSURER_SYNDICATE), bal_ins_before_re + 3_000_000);

        // Block 42 (>= trading_cutoff_block = 40): Primary coverage bids MUST be rejected (`ERR_TRADING_CUTOFF_PASSED`)!
        mock::set_block_number(42);
        assert_eq!(
            mock::transact_as(FARMER_BUYER, INS_EXCH, buy_cd.as_slice()),
            Err(ERR_TRADING_CUTOFF_PASSED)
        );

        // Block 52: Window ends! Real station rainfall = 124.00 mm -> 55.00% Linear Ramp payout (`5,500` bps)!
        // - Farmer (1,000 Long lots) receives 1,000 * 5,500 = 5,500,000 ($550.00 indemnity)!
        // - Insurer (600 remaining Short lots) receives 600 * 4,500 = 2,700,000 ($270.00 unused reserve)!
        // - Reinsurer (400 Short lots) receives 400 * 4,500 = 1,800,000 ($180.00 unused reserve)!
        // Total distributed = $550 + $270 + $180 = $1,000.0000 (10,000,000 units), lockedReserve == 0!
        mock::set_block_number(52);
        set_mock_peril(ORACLE_STATUS_FINALIZED, 5_500, 40, 50, 2, 5_500);
        let set_cd = CallEncoder::<64>::new(selector("settlePolicyMarket(bytes32)"))
            .push_bytes32(&peril_id);
        let paid_res = mock::transact_as(FARMER_BUYER, INS_EXCH, set_cd.as_slice()).unwrap();
        assert_eq!(read_u64_be(&paid_res, 24), 10_000_000);

        assert_eq!(bal(FARMER_BUYER), 25_000_000 - 800_000 + 5_500_000);
        assert_eq!(
            bal(INSURER_SYNDICATE),
            25_000_000 - 9_200_000 + 3_000_000 + 2_700_000
        );
        assert_eq!(bal(REINSURER_DESK), 25_000_000 - 3_000_000 + 1_800_000);
        let lr_cd = CallEncoder::<16>::new(selector("lockedReserveUnits()"));
        let lr_res = mock::transact_as(FARMER_BUYER, INS_EXCH, lr_cd.as_slice()).unwrap();
        assert_eq!(read_u64_be(&lr_res, 24), 0);
    }

    #[test]
    fn test_live_cat_post_cutoff_secondary_assignment_and_reinsurance_takeover() {
        const DISTRESSED_CAT_FUND: [u8; 20] = [0xD4; 20];

        mock::reset();
        mock::set_self_address(INS_EXCH);
        mock::register_hps(REG_ADDR, mock_registry);
        mock::register_hps(HFS_REG, mock_hfs_reg);
        mock::register_hps(QUOTE_LED, mock_ledger);
        mock::register_hps_with_code_hash(ORACLE_ADDR, ORACLE_CODE_HASH, mock_oracle);
        mock::register_hps(INS_EXCH, dispatch_calldata);

        mint(ESCROW_ID, 300_000_000);
        mock::set_block_number(10);
        let init_cd = CallEncoder::<160>::new(selector(
            "initialize(address,address,address,address)",
        ))
        .push_address(&REG_ADDR)
        .push_address(&HFS_REG)
        .push_address(&QUOTE_LED)
        .push_address(&ESCROW_ID);
        mock::transact_as(ESCROW_ID, INS_EXCH, init_cd.as_slice()).unwrap();

        let claim_cd = CallEncoder::<16>::new(selector("claimDemoTreasury()"));
        for u in [FARMER_BUYER, INSURER_SYNDICATE, REINSURER_DESK, DISTRESSED_CAT_FUND] {
            mock::transact_as(u, INS_EXCH, claim_cd.as_slice()).unwrap();
        }

        let peril_id = keccak256(b"FLORIDA_HURRICANE_CATBOND_LIVECAT_SECONDARY");
        set_mock_peril(ORACLE_STATUS_ACTIVE, 1_000, 40, 80, 2, 0);

        let list_cd = CallEncoder::<96>::new(selector("listPolicyMarket(bytes32,address)"))
            .push_bytes32(&peril_id)
            .push_address(&ORACLE_ADDR);
        mock::transact_as(INSURER_SYNDICATE, INS_EXCH, list_cd.as_slice()).unwrap();

        // Block 12 (< cutoff 40):
        // Insurer offers 1,500 primary lots @ 10.00%, Farmer buys 1,000 primary lots @ 10.00%
        // -> 1,000 lots match in Block 13, leaving 500 unfilled primary Ask lots resting on the book!
        mock::set_block_number(12);
        let uw_cd = CallEncoder::<128>::new(selector("underwritePolicy(bytes32,uint64,uint64)"))
            .push_bytes32(&peril_id)
            .push_u64(1_000)
            .push_u64(1_500);
        mock::transact_as(INSURER_SYNDICATE, INS_EXCH, uw_cd.as_slice()).unwrap();

        let buy_cd = CallEncoder::<128>::new(selector("buyPolicyCoverage(bytes32,uint64,uint64)"))
            .push_bytes32(&peril_id)
            .push_u64(1_000)
            .push_u64(1_000);
        mock::transact_as(FARMER_BUYER, INS_EXCH, buy_cd.as_slice()).unwrap();

        mock::set_block_number(13);
        let m_cd = CallEncoder::<64>::new(selector("matchPolicyMarket(bytes32)"))
            .push_bytes32(&peril_id);
        let mv1 = read_u64_be(&mock::transact_as(INSURER_SYNDICATE, INS_EXCH, m_cd.as_slice()).unwrap(), 24);
        assert_eq!(mv1, 1_000);
        // Insurer paid 1,500 * 9,000 = 13,500,000 units ($1,350.00): 9,000,000 matched + 4,500,000 resting!
        assert_eq!(bal(INSURER_SYNDICATE), 25_000_000 - 13_500_000);

        // Block 42 (>= cutoff 40, < end 80): Hurricane enters Florida Straits (Hazard jumps to 40.00%)!
        mock::set_block_number(42);
        set_mock_peril(ORACLE_STATUS_ACTIVE, 4_000, 40, 80, 2, 0);

        // 1. Primary orders MUST reject after cutoff!
        assert_eq!(
            mock::transact_as(DISTRESSED_CAT_FUND, INS_EXCH, buy_cd.as_slice()),
            Err(ERR_TRADING_CUTOFF_PASSED)
        );

        // 2. Two fresh non-holders (`buySecondaryPolicy` x `underwriteReinsurance`) trying to mint new OI
        //    MUST NOT match against each other AND the stale 500-lot pre-cutoff primary Ask MUST auto-refund!
        let sec_buy_try = CallEncoder::<128>::new(selector("buySecondaryPolicy(bytes32,uint64,uint64)"))
            .push_bytes32(&peril_id)
            .push_u64(4_000)
            .push_u64(200);
        mock::transact_as(DISTRESSED_CAT_FUND, INS_EXCH, sec_buy_try.as_slice()).unwrap();

        let sec_uw_try = CallEncoder::<128>::new(selector("underwriteReinsurance(bytes32,uint64,uint64)"))
            .push_bytes32(&peril_id)
            .push_u64(4_000)
            .push_u64(300);
        mock::transact_as(REINSURER_DESK, INS_EXCH, sec_uw_try.as_slice()).unwrap();

        mock::set_block_number(43);
        let mv_zero = read_u64_be(&mock::transact_as(INSURER_SYNDICATE, INS_EXCH, m_cd.as_slice()).unwrap(), 24);
        assert_eq!(mv_zero, 0); // Zero new OI minted!
        // Insurer's 500-lot pre-cutoff primary offer ($450.00 = 4,500,000 units) was automatically refunded!
        assert_eq!(bal(INSURER_SYNDICATE), 25_000_000 - 9_000_000);

        // 3. Now Farmer assigns 200 lots (`assignPolicy` @ 40.00%, $0 extra cash) AND Insurer cedes
        //    300 lots (`buyReinsurance` @ 40.00%, $0 extra cash)!
        let bal_farmer_pre = bal(FARMER_BUYER);
        let assign_cd = CallEncoder::<128>::new(selector("assignPolicy(bytes32,uint64,uint64)"))
            .push_bytes32(&peril_id)
            .push_u64(4_000)
            .push_u64(200);
        mock::transact_as(FARMER_BUYER, INS_EXCH, assign_cd.as_slice()).unwrap();
        assert_eq!(bal(FARMER_BUYER), bal_farmer_pre); // $0.00 extra cash deducted!

        let bal_ins_pre = bal(INSURER_SYNDICATE);
        let cede_cd = CallEncoder::<128>::new(selector("buyReinsurance(bytes32,uint64,uint64)"))
            .push_bytes32(&peril_id)
            .push_u64(4_000)
            .push_u64(300);
        mock::transact_as(INSURER_SYNDICATE, INS_EXCH, cede_cd.as_slice()).unwrap();
        assert_eq!(bal(INSURER_SYNDICATE), bal_ins_pre); // $0.00 extra cash deducted!

        // Block 44: Clear Live-Cat secondary batch -> all 200 assigned lots + 300 ceded lots (= 500 lots)
        // transfer cleanly to DISTRESSED_CAT_FUND (200 Long) and REINSURER_DESK (300 Short) with ΔOI = 0!
        mock::set_block_number(44);
        let mv_sec = read_u64_be(&mock::transact_as(INSURER_SYNDICATE, INS_EXCH, m_cd.as_slice()).unwrap(), 24);
        assert_eq!(mv_sec, 500);
        // Farmer received 200 * 4,000 = 800,000 ($80.00 — locking in 4x his $0.10/lot entry cost on 200 lots!)
        assert_eq!(bal(FARMER_BUYER), bal_farmer_pre + 800_000);
        // Insurer received 300 * 6,000 = 1,800,000 ($180.00 released reserve)
        assert_eq!(bal(INSURER_SYNDICATE), bal_ins_pre + 1_800_000);
        // Open interest strictly unchanged (`1,000` lots)!
        assert_eq!(load_market(1).unwrap().open_pairs, 1_000);
        assert_eq!(storage::get_u64(mkt_sec_vol_key(1).as_slice()), 500);

        // Block 82: Storm settles at 70.00% Linear Ramp payout (`7,000` bps)!
        // Longs: Farmer (800 lots -> $560) + DistressedCatFund (200 lots -> $140)
        // Shorts: Insurer (700 lots -> $210) + ReinsurerDesk (300 lots -> $90)
        // Total = $1,000.0000, lockedReserveUnits == 0!
        mock::set_block_number(82);
        set_mock_peril(ORACLE_STATUS_FINALIZED, 7_000, 40, 80, 2, 7_000);
        let set_cd = CallEncoder::<64>::new(selector("settlePolicyMarket(bytes32)"))
            .push_bytes32(&peril_id);
        let paid_res = mock::transact_as(FARMER_BUYER, INS_EXCH, set_cd.as_slice()).unwrap();
        assert_eq!(read_u64_be(&paid_res, 24), 10_000_000);

        let lr_cd = CallEncoder::<16>::new(selector("lockedReserveUnits()"));
        let lr_res = mock::transact_as(FARMER_BUYER, INS_EXCH, lr_cd.as_slice()).unwrap();
        assert_eq!(read_u64_be(&lr_res, 24), 0);
    }

    #[test]
    fn test_synoptic_1d_cnn_patch_slice_ring_hazard() {
        mock::reset();
        mock::set_self_address(INS_EXCH);
        mock::register_hps(REG_ADDR, mock_registry);
        mock::register_hps(HFS_REG, mock_hfs_reg);
        mock::register_hps(QUOTE_LED, mock_ledger);
        mock::register_hps(INS_EXCH, dispatch_calldata);

        let init_cd = CallEncoder::<160>::new(selector(
            "initialize(address,address,address,address)",
        ))
        .push_address(&REG_ADDR)
        .push_address(&HFS_REG)
        .push_address(&QUOTE_LED)
        .push_address(&ESCROW_ID);
        mock::transact_as(ESCROW_ID, INS_EXCH, init_cd.as_slice()).unwrap();

        let peril_id = keccak256(b"MANILA_SUPER_TYPHOON_CNN_RING");
        let mut calm_bps = 0u64;
        for _ in 0..12 {
            let push_cd = CallEncoder::<192>::new(selector(
                "pushSynopticTelemetry(bytes32,uint64,uint64,uint64,uint64)",
            ))
            .push_bytes32(&peril_id)
            .push_u64(1012) // calm 1012 hPa
            .push_u64(16)   // 16 km/h breeze
            .push_u64(1)    // 1 mm/hr
            .push_u64(0);
            let out = mock::transact_as(ESCROW_ID, INS_EXCH, push_cd.as_slice()).unwrap();
            calm_bps = read_u64_be(&out, 24);
        }

        // Now push 4 typhoon frames via O(slice) `patch_slice` ring updates
        let mut storm_bps = 0u64;
        for _ in 0..4 {
            let push_cd = CallEncoder::<192>::new(selector(
                "pushSynopticTelemetry(bytes32,uint64,uint64,uint64,uint64)",
            ))
            .push_bytes32(&peril_id)
            .push_u64(942) // severe 942 hPa eyewall drop
            .push_u64(210) // 210 km/h gusts
            .push_u64(95)  // 95 mm/hr torrential rain
            .push_u64(0);
            let out = mock::transact_as(ESCROW_ID, INS_EXCH, push_cd.as_slice()).unwrap();
            storm_bps = read_u64_be(&out, 24);
        }
        assert!(storm_bps > calm_bps + 3_000, "storm={storm_bps} calm={calm_bps}");

        let q_cd = CallEncoder::<64>::new(selector("getMlHazardScore(bytes32)"))
            .push_bytes32(&peril_id);
        let q_out = mock::transact_as(FARMER_BUYER, INS_EXCH, q_cd.as_slice()).unwrap();
        assert_eq!(read_u64_be(&q_out, 24), storm_bps);
    }
}
