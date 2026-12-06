//! # `betting-exchange` (`betting_exchange.wasm`) — Return-per-Dollar Prefunded Event Betting CLOB
//!
//! Discrete-Time MEV-Proof Central Limit Order Book (CLOB) Haltproof Subroutine (`HFS_TYPE_BETTING_EXCHANGE`)
//! where BOTH Buyers (Bids) and Sellers (Asks) prefund and settle in fiat (`AssetLedger`):
//!
//! 1. **Mandatory Verified Event Oracle Gate (`listEventMarket`)**:
//!    - Refuses to list any event unless `oracleAddr` runs an approved `HFS_TYPE_EVENT_ORACLE` WASM
//!      binary in `HfsRegistry` AND `oracle.getEventVerification(eventId)` confirms an active event
//!      backed by `>= 3` bonded `IdentityRegistry`-verified reporters under a strict BFT majority
//!      quorum (`quorum_m >= 2` and `quorum_m * 2 > reporter_count`).
//! 2. **Return-per-Dollar Bids & Asks with 100% Fiat Prefunding**:
//!    - `1` Contract Lot represents a `$1.00` (`LOT_PAYOUT_UNITS = 10_000` at 4 decimals) terminal
//!      payout pot:
//!      - **Buyers (`placeBidByReturn` / `placeBid`)** specify the minimum net return per dollar
//!        invested they want if the event occurs (`min_net_return_bps`, mapping monotonically to max
//!        stake `P_bid = floor(10^8 / (10_000 + r_bid))`), immediately debiting `open_lots * P_bid`
//!        fiat from Buyer to `escrowIdentity`.
//!      - **Sellers (`placeAskByReturn` / `placeAsk`)** specify the maximum net return per dollar
//!        they are willing to pay should the event occur (`max_net_return_bps`, mapping monotonically
//!        to `P_ask = ceil(10^8 / (10_000 + r_ask))`), immediately debiting Seller's full maximum
//!        fiat liability `open_lots * (10_000 - P_ask)` from Seller to `escrowIdentity`.
//! 3. **Secondary Trading / Early Exit Before Event Outcome**:
//!    - Prior Buyers holding `long_lots` can sell their wagers (`sellBoughtWager` or `placeAsk*`)
//!      with `$0` additional fiat required, receiving `filled_lots * P*` fiat immediately on match.
//!    - Prior Sellers holding `short_lots` can sell out of their liability (`closeShortLiability` or
//!      `placeBid*`) with `$0` additional fiat required, receiving `filled_lots * (10_000 - P*)`
//!      fiat immediately from Escrow on match while transferring/extinguishing their liability.
//! 4. **Live Moving Oracle Probability + Outcome Settlement**:
//!    - Continuously syncs moving `oracle_prob_bps` and implied fair return-per-dollar from
//!      `EventOracle`.
//!    - Once `EventOracle` finalizes (`YES = 1`, `NO = 2`, `VOID = 3`), `settleEventMarket` refunds
//!      all unfilled orders and transfers 100% of the escrowed pot (`10_000` units/lot) to Buyers
//!      (`YES`), Sellers (`NO`), or fair pre-halt value (`VOID`).

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::circuit_breaker::{
    reason_from_soccer_shock_kind, CircuitBreakerState, CB_REASON_MATCH_PENALTY,
    ERR_CIRCUIT_BREAKER_ACTIVE,
};
use hps_sdk::governance::{
    require_approved_hfs_code_hash, require_valid_identity, ERR_ALREADY_EXECUTED_IN_BLOCK,
    ERR_INVALID_DEX_ORDER, ERR_NOT_ORDER_OWNER, ERR_ORDERBOOK_FULL, ERR_ORDER_ALREADY_CANCELLED,
    ERR_ORDER_NOT_FOUND, HFS_TYPE_EVENT_ORACLE, HFS_TYPE_LEXI_WORLD_CUP,
};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

pub const LOT_PAYOUT_UNITS: u64 = 10_000; // $1.00 pot per lot (at 4 ledger decimals)
pub const PRICE_MIN_BPS: u64 = 100; // $0.0100 (1.00% prob -> +$99.00/dollar max return)
pub const PRICE_MAX_BPS: u64 = 9_900; // $0.9900 (99.00% prob -> +$0.0101/dollar min return)

pub const DEMO_BANKROLL_GRANT: u64 = 5_000_000; // $500.00 demo bankroll per claim
pub const MIN_REQUIRED_ORACLE_REPORTERS: u8 = 3;
pub const MIN_REQUIRED_ORACLE_QUORUM: u8 = 2;
pub const MIN_REQUIRED_TOTAL_BOND: u64 = 3_000_000; // >= $300.00 aggregate bonded reporter stake

pub const MAX_MARKETS: usize = 65_000;
pub const MAX_PRICE_LEVELS: usize = 64;
pub const MAX_ACTIVE_ORDERS_PER_SIDE: usize = 128;
pub const MAX_PENDING_PER_MARKET: usize = 128;
pub const MAX_AUTO_PUSH_SETTLE: u64 = 96;

const NONE_LVL: u16 = 0;
const NONE_ORD: u64 = 0;

pub const SIDE_BID: u8 = 1;
pub const SIDE_ASK: u8 = 2;

pub const STATUS_PENDING: u8 = 0;
pub const STATUS_ACTIVE: u8 = 1;
pub const STATUS_FILLED: u8 = 2;
pub const STATUS_CANCELLED: u8 = 3;

/// Optional Maker persistence flag (`keepInPlay = true`): keeps a resting quote active across
/// live material match shocks (`Goal`, `Red Card`, `Penalty`). Default (`0`) auto-cancels & refunds
/// pre-shock resting quotes before post-shock Taker cohorts can snipe stale prices.
pub const ORDER_FLAG_KEEP_IN_PLAY: u8 = 1;

pub const MKT_NONE: u8 = 0;
pub const MKT_ACTIVE: u8 = 1;
pub const MKT_SETTLED: u8 = 2;

pub const ORACLE_STATUS_ACTIVE: u8 = 1;
pub const ORACLE_STATUS_FINALIZED: u8 = 3;

pub const OUTCOME_NONE: u8 = 0;
pub const OUTCOME_YES: u8 = 1;
pub const OUTCOME_NO: u8 = 2;
pub const OUTCOME_VOID: u8 = 3;

pub const ERR_INSECURE_EVENT_ORACLE: i32 = -51;
pub const ERR_MARKET_ALREADY_LISTED: i32 = -52;
pub const ERR_MARKET_NOT_FOUND: i32 = -53;
pub const ERR_MARKET_LIMIT_REACHED: i32 = -54;
pub const ERR_MARKET_CLOSED_FOR_TRADING: i32 = -55;
pub const ERR_INSUFFICIENT_POSITION_TO_CLOSE: i32 = -56;
pub const ERR_ORACLE_NOT_FINALIZED: i32 = -57;
pub const ERR_FAUCET_DEPLETED: i32 = -46;

const TREE_HEADER_BYTES: usize = 12;
const LEVEL_NODE_BYTES: usize = 48;
const MAX_TREE_BYTES: usize = TREE_HEADER_BYTES + MAX_PRICE_LEVELS * LEVEL_NODE_BYTES;
const LEGACY_MARKET_STATE_BYTES: usize = 200;
const MARKET_STATE_BYTES: usize = 240;
const ORDER_RECORD_BYTES: usize = 104;
const POSITION_RECORD_BYTES: usize = 64;
const ORACLE_VER_BYTES: usize = 96;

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

const KEY_INIT: &[u8] = b"bx:init";
const KEY_ADMIN: &[u8] = b"bx:admin";
const KEY_REGISTRY: &[u8] = b"bx:reg";
const KEY_HFS_REGISTRY: &[u8] = b"bx:hfs_reg";
const KEY_QUOTE_LEDGER: &[u8] = b"bx:quote";
const KEY_ESCROW_ID: &[u8] = b"bx:escrow";
const KEY_LOCKED_ESCROW: &[u8] = b"bx:locked";
const KEY_MARKET_COUNT: &[u8] = b"bx:mkt_cnt";
const KEY_ORDER_SEQ: &[u8] = b"bx:ord_seq";

const EV_BX_INIT: [u8; 32] =
    event_topic("BettingExchangeInitialized(address,address,address,address)");
const EV_MARKET_LISTED: [u8; 32] =
    event_topic("EventMarketListed(bytes32,address,uint64,uint64,uint64)");
const EV_BET_ORDER_PLACED: [u8; 32] =
    event_topic("BetOrderPlaced(bytes32,uint64,address,uint8,uint64,uint64,uint64,uint64)");
const EV_BET_ORDER_CANCELLED: [u8; 32] =
    event_topic("BetOrderCancelled(bytes32,uint64,address,uint64,uint64)");
const EV_BET_MARKET_MATCHED: [u8; 32] =
    event_topic("BetMarketMatched(bytes32,uint64,uint64,uint64,uint64,uint64)");
const EV_BET_MARKET_SETTLED: [u8; 32] =
    event_topic("BetMarketSettled(bytes32,uint8,uint64,uint64)");
const EV_PAYOUT_CLAIMED: [u8; 32] =
    event_topic("BetPayoutDistributed(bytes32,address,uint8,uint64)");
const EV_BET_SHOCK_SWEEP: [u8; 32] =
    event_topic("BetMarketShockSwept(bytes32,uint64,uint64,uint64)");

hps_entry! {
    "initialize(address,address,address,address)"       => handle_initialize,
    "claimDemoBankroll()"                               => handle_claim_demo_bankroll,
    "listEventMarket(bytes32,address)"                  => handle_list_event_market,
    "listEventMarketWithSource(bytes32,address,address,uint64)" => handle_list_event_market_with_source,
    "setMarketShockSource(bytes32,address,uint64)"      => handle_set_market_shock_source,
    "syncOracleProbability(bytes32)"                    => handle_sync_oracle_probability,
    "placeBidByReturn(bytes32,uint64,uint64)"           => handle_place_bid_by_return,
    "placeAskByReturn(bytes32,uint64,uint64)"           => handle_place_ask_by_return,
    "placeBidByReturnWithFlags(bytes32,uint64,uint64,bool)" => handle_place_bid_by_return_with_flags,
    "placeAskByReturnWithFlags(bytes32,uint64,uint64,bool)" => handle_place_ask_by_return_with_flags,
    "placeBid(bytes32,uint64,uint64)"                   => handle_place_bid,
    "placeAsk(bytes32,uint64,uint64)"                   => handle_place_ask,
    "placeBidWithFlags(bytes32,uint64,uint64,bool)"     => handle_place_bid_with_flags,
    "placeAskWithFlags(bytes32,uint64,uint64,bool)"     => handle_place_ask_with_flags,
    "sellBoughtWager(bytes32,uint64,uint64)"            => handle_sell_bought_wager,
    "closeShortLiability(bytes32,uint64,uint64)"        => handle_close_short_liability,
    "cancelOrder(uint64)"                               => handle_cancel_order,
    "matchMarket(bytes32)"                              => handle_match_market,
    "matchAllMarkets()"                                 => handle_match_all_markets,
    "settleEventMarket(bytes32)"                        => handle_settle_event_market,
    "claimPayout(bytes32)"                              => handle_claim_payout,
    "getMarketsOverview()"                              => handle_get_markets_overview,
    "getMarketSnapshot(bytes32)"                        => handle_get_market_snapshot,
    "getTraderPortfolio(address)"                       => handle_get_trader_portfolio,
    "getPosition(bytes32,address)"                      => handle_get_position,
    "getOrder(uint64)"                                  => handle_get_order,
    "marketCount()"                                     => handle_market_count,
    "orderCount()"                                      => handle_order_count,
    "lockedEscrowUnits()"                               => handle_locked_escrow_units,
    "quoteLedger()"                                     => handle_quote_ledger,
    "escrowIdentity()"                                  => handle_escrow_identity,
    "identityRegistry()"                                => handle_identity_registry,
    "hfsRegistry()"                                     => handle_hfs_registry,
    "getMarketCircuitBreaker(bytes32)"                  => handle_get_market_circuit_breaker,
    "getGlobalCircuitBreaker()"                         => handle_get_global_circuit_breaker,
    "configureMarketCircuitBreaker(bytes32,bool,uint64,uint64,uint64)" => handle_configure_market_cb,
    "triggerMarketCircuitBreaker(bytes32,uint64,uint64)" => handle_trigger_market_cb,
    "resumeMarketTrading(bytes32)"                      => handle_resume_market_trading,
    "triggerGlobalCircuitBreaker(uint64,uint64)"        => handle_trigger_global_cb,
    "resumeGlobalTrading()"                             => handle_resume_global_trading,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BetOrder {
    pub order_id: u64,
    pub market_idx: u16,
    pub trader: [u8; 20],
    pub side: u8,
    pub status: u8,
    pub flags: u8,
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
            status: 0,
            flags: 0,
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
    pub final_outcome: u8,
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
    pub shock_source_addr: [u8; 20],
    pub shock_match_id: u64,
    pub last_swept_shock_block: u64,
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
struct OracleVerification {
    exists: bool,
    status: u8,
    reporter_count: u8,
    quorum_m: u8,
    final_outcome: u8,
    current_prob_bps: u64,
    prob_seq: u64,
    total_bonded_units: u64,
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
    let px = ((numer + denom - 1) / denom) as u64;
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

fn store_market(m: &MarketState) {
    let k = mkt_state_key(m.market_idx);
    let mut b = [0u8; MARKET_STATE_BYTES];
    b[0..2].copy_from_slice(&m.market_idx.to_be_bytes());
    b[2] = m.status;
    b[3] = m.final_outcome;
    b[4] = m.oracle_reporter_count;
    b[5] = m.oracle_quorum_m;
    b[6] = m.settled_cohort_set;
    b[7] = m.explicit_match_set;
    b[8..40].copy_from_slice(&m.event_id);
    b[40..60].copy_from_slice(&m.oracle_addr);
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
    b[200..220].copy_from_slice(&m.shock_source_addr);
    b[224..232].copy_from_slice(&m.shock_match_id.to_be_bytes());
    b[232..240].copy_from_slice(&m.last_swept_shock_block.to_be_bytes());
    storage::set(k.as_slice(), &b);
}

fn load_market(mkt_idx: u16) -> Option<MarketState> {
    if mkt_idx == 0 {
        return None;
    }
    let k = mkt_state_key(mkt_idx);
    let mut b = [0u8; MARKET_STATE_BYTES];
    let n = storage::get_into(k.as_slice(), &mut b)?;
    if n < LEGACY_MARKET_STATE_BYTES {
        return None;
    }
    if b[2] == MKT_NONE {
        return None;
    }
    let mut event_id = [0u8; 32];
    event_id.copy_from_slice(&b[8..40]);
    let mut oracle_addr = [0u8; 20];
    oracle_addr.copy_from_slice(&b[40..60]);
    let mut shock_source_addr = [0u8; 20];
    if n >= 220 {
        shock_source_addr.copy_from_slice(&b[200..220]);
    }
    let shock_match_id = if n >= 232 {
        u64::from_be_bytes([
            b[224], b[225], b[226], b[227], b[228], b[229], b[230], b[231],
        ])
    } else {
        0
    };
    let last_swept_shock_block = if n >= 240 {
        u64::from_be_bytes([
            b[232], b[233], b[234], b[235], b[236], b[237], b[238], b[239],
        ])
    } else {
        0
    };
    Some(MarketState {
        market_idx: u16::from_be_bytes([b[0], b[1]]),
        status: b[2],
        final_outcome: b[3],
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
        shock_source_addr,
        shock_match_id,
        last_swept_shock_block,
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
    b[10] = ord.side;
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
    b[96] = ord.flags;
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
        side: b[10],
        status: b[11],
        flags: b[96],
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

fn query_oracle_verification(
    oracle_addr: &[u8; 20],
    event_id: &[u8; 32],
) -> Result<OracleVerification, i32> {
    let cd = CallEncoder::<64>::new(const { selector("getEventVerification(bytes32)") })
        .push_bytes32(event_id);
    let raw = call::static_call_raw(oracle_addr, cd.as_slice())
        .map_err(|_| ERR_INSECURE_EVENT_ORACLE)?;
    if raw.len() < 64 + ORACLE_VER_BYTES {
        return Err(ERR_INSECURE_EVENT_ORACLE);
    }
    let v = &raw[64..64 + ORACLE_VER_BYTES];
    Ok(OracleVerification {
        exists: v[0] == 1,
        status: v[1],
        reporter_count: v[2],
        quorum_m: v[3],
        final_outcome: v[4],
        current_prob_bps: u64::from_be_bytes([
            v[8], v[9], v[10], v[11], v[12], v[13], v[14], v[15],
        ]),
        prob_seq: u64::from_be_bytes([
            v[32], v[33], v[34], v[35], v[36], v[37], v[38], v[39],
        ]),
        total_bonded_units: u64::from_be_bytes([
            v[72], v[73], v[74], v[75], v[76], v[77], v[78], v[79],
        ]),
    })
}

fn query_oracle_shock_block(oracle_addr: &[u8; 20], event_id: &[u8; 32]) -> u64 {
    let cd = CallEncoder::<64>::new(const { selector("getEventShockBlock(bytes32)") })
        .push_bytes32(event_id);
    call::static_call_u64(oracle_addr, cd.as_slice()).unwrap_or(0)
}

/// Queries `(last_shock_block, shock_kind, is_danger_state)` from an attached `HFS_TYPE_LEXI_WORLD_CUP` match engine.
fn query_lwc_shock_state(shock_source_addr: &[u8; 20], match_id: u64) -> (u64, u8, bool) {
    if *shock_source_addr == [0u8; 20] || match_id == 0 {
        return (0, 0, false);
    }
    let cd = CallEncoder::<64>::new(const { selector("getMatchShockState(uint64)") })
        .push_u64(match_id);
    let Ok(raw) = call::static_call_raw(shock_source_addr, cd.as_slice()) else {
        return (0, 0, false);
    };
    if raw.len() < 32 {
        return (0, 0, false);
    }
    let stored_mid = u64::from_be_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    if stored_mid != match_id {
        return (0, 0, false);
    }
    let last_shock_blk = u64::from_be_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let shock_kind = raw[24];
    let is_danger = raw[25] != 0;
    (last_shock_blk, shock_kind, is_danger)
}

const KEY_GLOBAL_CB: &[u8] = b"bx:cb_global";

fn mkt_cb_key(event_id: &[u8; 32]) -> KeyBuilder<40> {
    KeyBuilder::<40>::new().push(b"bx:cb:").push(event_id)
}

fn load_global_cb() -> CircuitBreakerState {
    CircuitBreakerState::load_or_default(KEY_GLOBAL_CB, CircuitBreakerState::default_global_guard())
}

fn load_mkt_cb(mkt: &MarketState) -> CircuitBreakerState {
    let mut cb = CircuitBreakerState::load_or_default(
        mkt_cb_key(&mkt.event_id).as_slice(),
        CircuitBreakerState::default_betting(),
    );
    if cb.reference_price == 0 {
        cb.reference_price = if mkt.last_clearing_price_bps > 0 {
            mkt.last_clearing_price_bps
        } else {
            mkt.oracle_prob_bps
        };
    }
    cb
}

fn save_mkt_cb(event_id: &[u8; 32], cb: &CircuitBreakerState) {
    cb.save(mkt_cb_key(event_id).as_slice());
}

fn ensure_bx_governance() -> Result<[u8; 20], i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let caller = context::msg_sender();
    let admin = storage::get_address(KEY_ADMIN).unwrap_or([0u8; 20]);
    if admin != [0u8; 20] && caller == admin {
        return Ok(caller);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-10)?;
    require_valid_identity(&registry, &caller)?;
    if admin == [0u8; 20] {
        storage::set_address(KEY_ADMIN, &caller);
        return Ok(caller);
    }
    Err(-12)
}

/// Synchronizes live `LexiWorldCup` (`Goal` / `Red Card` / `Penalty`) and `EventOracle` shock state
/// into the market's shared `CircuitBreakerState`:
/// 1. Sweeps & refunds 100% `PUSD` of pre-shock non-`keepInPlay` quotes (`ord.block_number < shock_blk`).
/// 2. Trips the market's `CircuitBreakerState` for `cooldown_blocks` anchored to `shock_blk` (and holds
///    suspension while an active Penalty Kick `lwc_danger` is in progress).
fn sync_market_circuit_breaker(
    mkt: &mut MarketState,
    current_block: u64,
) -> Result<(CircuitBreakerState, bool), i32> {
    let global_cb = load_global_cb();
    let mut mkt_cb = load_mkt_cb(mkt);

    let ora_shock = query_oracle_shock_block(&mkt.oracle_addr, &mkt.event_id);
    let (lwc_shock, lwc_kind, lwc_danger) =
        query_lwc_shock_state(&mkt.shock_source_addr, mkt.shock_match_id);
    let shock_blk = ora_shock.max(lwc_shock);

    if shock_blk > mkt.last_swept_shock_block || shock_blk > mkt_cb.last_external_shock_block {
        let mut swept_orders = 0u64;
        if shock_blk > mkt.last_swept_shock_block {
            let (so, _sf) = sweep_preshock_non_persistent_orders(mkt, shock_blk)?;
            swept_orders = so;
        }
        if mkt_cb.enabled && shock_blk > mkt_cb.last_external_shock_block {
            let reason = reason_from_soccer_shock_kind(
                if lwc_shock >= ora_shock { lwc_kind } else { 0 },
                lwc_danger,
            );
            let ref_px = mkt_cb.reference_price;
            mkt_cb.last_external_shock_block = shock_blk;
            mkt_cb.trip_auto(
                mkt.event_id,
                shock_blk,
                reason,
                ref_px,
                mkt.oracle_prob_bps,
                swept_orders,
                0,
            );
            mkt_cb.reference_price = mkt.oracle_prob_bps;
            save_mkt_cb(&mkt.event_id, &mkt_cb);
        }
    }

    if lwc_danger && mkt_cb.enabled {
        let min_until = current_block.saturating_add(1);
        if mkt_cb.halt_until_block < min_until {
            mkt_cb.halt_until_block = min_until;
            mkt_cb.last_reason = CB_REASON_MATCH_PENALTY;
            save_mkt_cb(&mkt.event_id, &mkt_cb);
        }
    }

    let halted = global_cb.is_halted(current_block) || mkt_cb.is_halted(current_block) || lwc_danger;
    Ok((mkt_cb, halted))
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
    CircuitBreakerState::default_global_guard().save(KEY_GLOBAL_CB);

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
/// 1. `HfsRegistry` canonical `HFS_TYPE_EVENT_ORACLE` WASM `code_hash` verification, AND
/// 2. Live on-chain `EventOracle` BFT quorum (`>= 3` bonded Identity reporters, `quorum_m * 2 > N`,
///    `total_bonded_units >= MIN_REQUIRED_TOTAL_BOND`, active status, valid initial probability).
fn list_event_market_internal(
    event_id: [u8; 32],
    oracle_addr: [u8; 20],
    shock_source_addr: [u8; 20],
    shock_match_id: u64,
) -> Result<(), i32> {
    let (_registry, _caller) = ensure_initialized_and_valid_caller()?;
    if event_id == [0u8; 32] || oracle_addr == [0u8; 20] {
        return Err(ERR_INSECURE_EVENT_ORACLE);
    }
    if storage::get_u64(event_to_mkt_key(&event_id).as_slice()) != 0 {
        return Err(ERR_MARKET_ALREADY_LISTED);
    }

    let mkt_cnt = storage::get_u64(KEY_MARKET_COUNT);
    if (mkt_cnt as usize) >= MAX_MARKETS {
        return Err(ERR_MARKET_LIMIT_REACHED);
    }

    let hfs_reg = storage::get_address(KEY_HFS_REGISTRY).ok_or(-10)?;
    require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_EVENT_ORACLE, &oracle_addr)?;
    if shock_source_addr != [0u8; 20] {
        require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_LEXI_WORLD_CUP, &shock_source_addr)?;
    }

    let ver = query_oracle_verification(&oracle_addr, &event_id)?;
    if !ver.exists
        || ver.status != ORACLE_STATUS_ACTIVE
        || ver.reporter_count < MIN_REQUIRED_ORACLE_REPORTERS
        || ver.quorum_m < MIN_REQUIRED_ORACLE_QUORUM
        || (ver.quorum_m as usize) * 2 <= (ver.reporter_count as usize)
        || ver.total_bonded_units < MIN_REQUIRED_TOTAL_BOND
        || !(PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&ver.current_prob_bps)
    {
        return Err(ERR_INSECURE_EVENT_ORACLE);
    }

    let init_swept = if shock_source_addr != [0u8; 20] && shock_match_id > 0 {
        query_lwc_shock_state(&shock_source_addr, shock_match_id).0
    } else {
        query_oracle_shock_block(&oracle_addr, &event_id)
    };

    let mkt_idx = (mkt_cnt + 1) as u16;
    let mkt = MarketState {
        market_idx: mkt_idx,
        status: MKT_ACTIVE,
        final_outcome: OUTCOME_NONE,
        oracle_reporter_count: ver.reporter_count,
        oracle_quorum_m: ver.quorum_m,
        event_id,
        oracle_addr,
        oracle_prob_bps: ver.current_prob_bps,
        oracle_prob_seq: ver.prob_seq,
        last_clearing_price_bps: ver.current_prob_bps,
        void_settle_price_bps: ver.current_prob_bps,
        shock_source_addr,
        shock_match_id,
        last_swept_shock_block: init_swept,
        ..MarketState::default()
    };
    store_market(&mkt);
    let mut init_cb = CircuitBreakerState::default_betting();
    init_cb.reference_price = ver.current_prob_bps;
    init_cb.last_external_shock_block = init_swept;
    save_mkt_cb(&event_id, &init_cb);
    storage::set_u64(event_to_mkt_key(&event_id).as_slice(), mkt_idx as u64);
    storage::set_u64(KEY_MARKET_COUNT, mkt_idx as u64);

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&(mkt_idx as u64).to_be_bytes());
    ev[8..16].copy_from_slice(&ver.current_prob_bps.to_be_bytes());
    ev[16..24].copy_from_slice(&(ver.quorum_m as u64).to_be_bytes());
    events::emit(&[EV_MARKET_LISTED, event_id, addr_topic(&oracle_addr)], &ev);

    ret::write_u64_word(mkt_idx as u64);
    Ok(())
}

fn handle_list_event_market(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let oracle_addr = args.address(1).ok_or(-3)?;
    list_event_market_internal(event_id, oracle_addr, [0u8; 20], 0)
}

fn handle_list_event_market_with_source(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let oracle_addr = args.address(1).ok_or(-3)?;
    let shock_source_addr = args.address(2).ok_or(-3)?;
    let shock_match_id = args.u64(3).ok_or(-3)?;
    list_event_market_internal(event_id, oracle_addr, shock_source_addr, shock_match_id)
}

fn handle_set_market_shock_source(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _caller) = ensure_initialized_and_valid_caller()?;
    let event_id = args.bytes32(0).ok_or(-3)?;
    let shock_source_addr = args.address(1).ok_or(-3)?;
    let shock_match_id = args.u64(2).ok_or(-3)?;
    if shock_source_addr != [0u8; 20] {
        let hfs_reg = storage::get_address(KEY_HFS_REGISTRY).ok_or(-10)?;
        require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_LEXI_WORLD_CUP, &shock_source_addr)?;
    }
    let mut mkt = load_market_by_event(&event_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    if mkt.status != MKT_ACTIVE {
        return Err(ERR_MARKET_CLOSED_FOR_TRADING);
    }
    mkt.shock_source_addr = shock_source_addr;
    mkt.shock_match_id = shock_match_id;
    if shock_source_addr != [0u8; 20] && shock_match_id > 0 {
        let cur_shk = query_lwc_shock_state(&shock_source_addr, shock_match_id).0;
        if cur_shk > mkt.last_swept_shock_block {
            mkt.last_swept_shock_block = cur_shk;
        }
    }
    store_market(&mkt);
    ret::write_bool(true);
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
        if (PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&ver.current_prob_bps) {
            mkt.oracle_prob_bps = ver.current_prob_bps;
            mkt.void_settle_price_bps = ver.current_prob_bps;
        }
        mkt.oracle_prob_seq = ver.prob_seq;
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
    close_only: bool,
    flags: u8,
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
    if (PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&ver.current_prob_bps) {
        mkt.oracle_prob_bps = ver.current_prob_bps;
        mkt.void_settle_price_bps = ver.current_prob_bps;
    }
    mkt.oracle_prob_seq = ver.prob_seq;

    let current_block = context::block_number();
    let (_mkt_cb, cb_halted) = sync_market_circuit_breaker(&mut mkt, current_block)?;
    if cb_halted {
        store_market(&mkt);
        return Err(ERR_CIRCUIT_BREAKER_ACTIVE);
    }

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

    let close_qty = if close_only {
        if avail_opp < lots {
            return Err(ERR_INSUFFICIENT_POSITION_TO_CLOSE);
        }
        lots
    } else {
        lots.min(avail_opp)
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
        status: STATUS_PENDING,
        flags: flags & ORDER_FLAG_KEEP_IN_PLAY,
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
    ev[1] = ord.flags;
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
    let _ = place_order_core(&event_id, SIDE_BID, price_bps, lots, false, 0)?;
    Ok(())
}

fn handle_place_ask_by_return(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let max_net_return_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let price_bps = ask_price_from_max_return_bps(max_net_return_bps).ok_or(ERR_INVALID_DEX_ORDER)?;
    let _ = place_order_core(&event_id, SIDE_ASK, price_bps, lots, false, 0)?;
    Ok(())
}

fn handle_place_bid_by_return_with_flags(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let min_net_return_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let keep_in_play = args.bool(3).ok_or(-3)?;
    let flags = if keep_in_play { ORDER_FLAG_KEEP_IN_PLAY } else { 0 };
    let price_bps = bid_price_from_min_return_bps(min_net_return_bps).ok_or(ERR_INVALID_DEX_ORDER)?;
    let _ = place_order_core(&event_id, SIDE_BID, price_bps, lots, false, flags)?;
    Ok(())
}

fn handle_place_ask_by_return_with_flags(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let max_net_return_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let keep_in_play = args.bool(3).ok_or(-3)?;
    let flags = if keep_in_play { ORDER_FLAG_KEEP_IN_PLAY } else { 0 };
    let price_bps = ask_price_from_max_return_bps(max_net_return_bps).ok_or(ERR_INVALID_DEX_ORDER)?;
    let _ = place_order_core(&event_id, SIDE_ASK, price_bps, lots, false, flags)?;
    Ok(())
}

fn handle_place_bid(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let _ = place_order_core(&event_id, SIDE_BID, price_bps, lots, false, 0)?;
    Ok(())
}

fn handle_place_ask(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let _ = place_order_core(&event_id, SIDE_ASK, price_bps, lots, false, 0)?;
    Ok(())
}

fn handle_place_bid_with_flags(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let keep_in_play = args.bool(3).ok_or(-3)?;
    let flags = if keep_in_play { ORDER_FLAG_KEEP_IN_PLAY } else { 0 };
    let _ = place_order_core(&event_id, SIDE_BID, price_bps, lots, false, flags)?;
    Ok(())
}

fn handle_place_ask_with_flags(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let keep_in_play = args.bool(3).ok_or(-3)?;
    let flags = if keep_in_play { ORDER_FLAG_KEEP_IN_PLAY } else { 0 };
    let _ = place_order_core(&event_id, SIDE_ASK, price_bps, lots, false, flags)?;
    Ok(())
}

/// Secondary Exit for Prior Buyers: sells up to `free_long_lots` with `$0` new fiat required.
fn handle_sell_bought_wager(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let min_sale_price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let _ = place_order_core(&event_id, SIDE_ASK, min_sale_price_bps, lots, true, 0)?;
    Ok(())
}

/// Secondary Exit for Prior Sellers: exits up to `free_short_lots` liability with `$0` new fiat required.
fn handle_close_short_liability(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let max_buyback_price_bps = args.u64(1).ok_or(-3)?;
    let lots = args.u64(2).ok_or(-3)?;
    let _ = place_order_core(&event_id, SIDE_BID, max_buyback_price_bps, lots, true, 0)?;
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
        if pre_mkt.status == MKT_ACTIVE
            && !load_global_cb().is_halted(current_block)
            && !load_mkt_cb(&pre_mkt).is_halted(current_block)
        {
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

fn load_crossing_cohorts(
    tree: &PriceLevelArena,
    clearing_price: u64,
    max_target_volume: u64,
    out_orders: &mut [BetOrder; MAX_ACTIVE_ORDERS_PER_SIDE],
    out_lvl_idxs: &mut [u16; MAX_ACTIVE_ORDERS_PER_SIDE],
) -> usize {
    let mut count = 0usize;
    let mut accum_qty = 0u64;
    let mut lvl_idx = tree.best_head;
    let mut lvl_guard = 0usize;

    while lvl_idx != NONE_LVL && accum_qty < max_target_volume && lvl_guard < MAX_PRICE_LEVELS {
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
        while oid != NONE_ORD
            && accum_qty < max_target_volume
            && count < MAX_ACTIVE_ORDERS_PER_SIDE
        {
            let Some(first_ord) = load_order(oid) else {
                break;
            };
            let cohort_block = first_ord.block_number;
            let mut cohort_qty = first_ord.rem_qty;
            let mut next_oid = first_ord.next_order_id;
            out_orders[count] = first_ord;
            out_lvl_idxs[count] = lvl_idx;
            count += 1;

            while next_oid != NONE_ORD && count < MAX_ACTIVE_ORDERS_PER_SIDE {
                let Some(next_ord) = load_order(next_oid) else {
                    next_oid = NONE_ORD;
                    break;
                };
                if next_ord.block_number != cohort_block {
                    break;
                }
                cohort_qty = cohort_qty.saturating_add(next_ord.rem_qty);
                next_oid = next_ord.next_order_id;
                out_orders[count] = next_ord;
                out_lvl_idxs[count] = lvl_idx;
                count += 1;
            }

            accum_qty = accum_qty.saturating_add(cohort_qty);
            oid = next_oid;
        }

        lvl_idx = lvl.next_worse;
        lvl_guard += 1;
    }
    count
}

fn allocate_cohort_fills(
    orders: &[BetOrder; MAX_ACTIVE_ORDERS_PER_SIDE],
    count: usize,
    target_volume: u64,
    fills: &mut [u64; MAX_ACTIVE_ORDERS_PER_SIDE],
) -> u64 {
    let mut z = 0usize;
    while z < count {
        fills[z] = 0;
        z += 1;
    }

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
            cohort_qty = cohort_qty.saturating_add(orders[k].rem_qty);
            k += 1;
        }
        if cohort_qty == 0 {
            idx = end;
            continue;
        }

        if rem_to_fill >= cohort_qty {
            k = idx;
            while k < end {
                fills[k] = orders[k].rem_qty;
                total_filled = total_filled.saturating_add(fills[k]);
                k += 1;
            }
            rem_to_fill -= cohort_qty;
        } else {
            k = idx;
            while k < end {
                let num = (rem_to_fill as u128) * (orders[k].rem_qty as u128);
                let fl = (num / (cohort_qty as u128)) as u64;
                fills[k] = fl;
                total_filled = total_filled.saturating_add(fl);
                k += 1;
            }
            rem_to_fill = 0;
        }
        idx = end;
    }
    total_filled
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
                if fills[cur_k] > 0 || s == 0 || s + 1 == surv_cnt {
                    store_order(&orders[cur_k]);
                }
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

/// Sweeps and refunds all non-persistent (`(ord.flags & ORDER_FLAG_KEEP_IN_PLAY) == 0`) active resting
/// and pre-shock pending Maker quotes placed strictly before `shock_blk` (`ord.block_number < shock_blk`),
/// preventing mempool VRF-share / stadium-latency Takers in cohort `shock_blk` from sniping pre-goal quotes.
fn sweep_preshock_non_persistent_orders(
    mkt: &mut MarketState,
    shock_blk: u64,
) -> Result<(u64, u64), i32> {
    let quote_ledger = storage::get_address(KEY_QUOTE_LEDGER).ok_or(-10)?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;
    let mut swept_orders = 0u64;
    let mut swept_fiat = 0u64;

    // 1. Sweep resting Bids & Asks placed at `block_number < shock_blk` without `ORDER_FLAG_KEEP_IN_PLAY`
    for is_bid in [true, false] {
        let tree = load_tree(mkt.market_idx, is_bid);
        let mut cancel_oids = [0u64; MAX_ACTIVE_ORDERS_PER_SIDE];
        let mut cancel_cnt = 0usize;

        let mut lvl_idx = tree.best_head;
        let mut lvl_guard = 0usize;
        while lvl_idx != NONE_LVL && lvl_guard < MAX_PRICE_LEVELS {
            let lvl = tree.node(lvl_idx);
            let mut oid = lvl.head_order_id;
            let mut ord_guard = 0usize;
            while oid != NONE_ORD
                && cancel_cnt < MAX_ACTIVE_ORDERS_PER_SIDE
                && ord_guard < MAX_ACTIVE_ORDERS_PER_SIDE
            {
                let Some(ord) = load_order(oid) else {
                    break;
                };
                if ord.block_number < shock_blk && (ord.flags & ORDER_FLAG_KEEP_IN_PLAY) == 0 {
                    cancel_oids[cancel_cnt] = oid;
                    cancel_cnt += 1;
                }
                oid = ord.next_order_id;
                ord_guard += 1;
            }
            lvl_idx = lvl.next_worse;
            lvl_guard += 1;
        }

        let mut k = 0usize;
        while k < cancel_cnt {
            if let Some(mut ord) = load_order(cancel_oids[k]) {
                if ord.status == STATUS_ACTIVE && ord.rem_qty > 0 {
                    let trader = ord.trader;
                    let (ref_lots, ref_fiat) =
                        unlink_and_refund_single_order(mkt, &mut ord, &quote_ledger, &escrow_id)?;
                    swept_orders += 1;
                    swept_fiat = swept_fiat.saturating_add(ref_fiat);
                    let mut ev = [0u8; 16];
                    ev[0..8].copy_from_slice(&ref_lots.to_be_bytes());
                    ev[8..16].copy_from_slice(&ref_fiat.to_be_bytes());
                    events::emit(
                        &[
                            EV_BET_ORDER_CANCELLED,
                            mkt.event_id,
                            u64_topic(cancel_oids[k]),
                            addr_topic(&trader),
                        ],
                        &ev,
                    );
                }
            }
            k += 1;
        }
    }

    // 2. Also sweep any pre-shock pending orders (`ord.block_number < shock_blk`) without `keepInPlay`
    let mut pend_oids = [0u64; MAX_PENDING_PER_MARKET];
    let mut pend_cnt = 0usize;
    let mut p_cur = mkt.pending_head;
    let mut p_guard = 0usize;
    while p_cur != NONE_ORD && pend_cnt < MAX_PENDING_PER_MARKET && p_guard < MAX_PENDING_PER_MARKET {
        let Some(ord) = load_order(p_cur) else {
            break;
        };
        if ord.block_number >= shock_blk {
            break;
        }
        if (ord.flags & ORDER_FLAG_KEEP_IN_PLAY) == 0 {
            pend_oids[pend_cnt] = p_cur;
            pend_cnt += 1;
        }
        p_cur = ord.next_order_id;
        p_guard += 1;
    }

    let mut p = 0usize;
    while p < pend_cnt {
        if let Some(mut ord) = load_order(pend_oids[p]) {
            if ord.status == STATUS_PENDING && ord.rem_qty > 0 {
                let trader = ord.trader;
                let (ref_lots, ref_fiat) =
                    unlink_and_refund_single_order(mkt, &mut ord, &quote_ledger, &escrow_id)?;
                swept_orders += 1;
                swept_fiat = swept_fiat.saturating_add(ref_fiat);
                let mut ev = [0u8; 16];
                ev[0..8].copy_from_slice(&ref_lots.to_be_bytes());
                ev[8..16].copy_from_slice(&ref_fiat.to_be_bytes());
                events::emit(
                    &[
                        EV_BET_ORDER_CANCELLED,
                        mkt.event_id,
                        u64_topic(pend_oids[p]),
                        addr_topic(&trader),
                    ],
                    &ev,
                );
            }
        }
        p += 1;
    }

    mkt.last_swept_shock_block = shock_blk;
    if swept_orders > 0 {
        let mut sev = [0u8; 24];
        sev[0..8].copy_from_slice(&shock_blk.to_be_bytes());
        sev[8..16].copy_from_slice(&swept_orders.to_be_bytes());
        sev[16..24].copy_from_slice(&swept_fiat.to_be_bytes());
        events::emit(&[EV_BET_SHOCK_SWEEP, mkt.event_id], &sev);
    }
    Ok((swept_orders, swept_fiat))
}

fn settle_market_prior_cohorts(mkt: &mut MarketState, current_block: u64) -> Result<u64, i32> {
    if mkt.status != MKT_ACTIVE {
        return Ok(0);
    }
    // Check live EventOracle first: if finalized, settle the market instead of matching stale orders!
    let ver = query_oracle_verification(&mkt.oracle_addr, &mkt.event_id)?;
    if ver.status == ORACLE_STATUS_FINALIZED {
        settle_event_internal(mkt, ver.final_outcome)?;
        return Ok(0);
    }
    if (PRICE_MIN_BPS..=PRICE_MAX_BPS).contains(&ver.current_prob_bps) {
        mkt.oracle_prob_bps = ver.current_prob_bps;
        mkt.void_settle_price_bps = ver.current_prob_bps;
    }
    mkt.oracle_prob_seq = ver.prob_seq;

    // Synchronize Goal / Red Card / Penalty / Oracle shock state & sweep pre-shock `!keepInPlay` orders FIRST!
    let (mut mkt_cb, cb_halted) = sync_market_circuit_breaker(mkt, current_block)?;
    if cb_halted {
        store_market(mkt);
        return Ok(0);
    }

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

    let mut bid_tree = load_tree(mkt.market_idx, true);
    let mut ask_tree = load_tree(mkt.market_idx, false);
    let mut ingested_ids = [0u64; MAX_PENDING_PER_MARKET];
    let mut ingested_len = 0usize;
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
            if ingested_len < MAX_PENDING_PER_MARKET {
                ingested_ids[ingested_len] = ord.order_id;
                ingested_len += 1;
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
    let mut cb_qtys = [0u64; MAX_PRICE_LEVELS];
    let mut cb_len = 0usize;
    let mut cur = bid_tree.best_head;
    while cur != NONE_LVL && cb_len < MAX_PRICE_LEVELS {
        let lvl = bid_tree.node(cur);
        if lvl.price < min_cross_px {
            break;
        }
        cb_prices[cb_len] = lvl.price;
        cb_qtys[cb_len] = lvl.total_qty;
        cb_len += 1;
        cur = lvl.next_worse;
    }

    let mut ca_prices = [0u64; MAX_PRICE_LEVELS];
    let mut ca_qtys = [0u64; MAX_PRICE_LEVELS];
    let mut ca_len = 0usize;
    cur = ask_tree.best_head;
    while cur != NONE_LVL && ca_len < MAX_PRICE_LEVELS {
        let lvl = ask_tree.node(cur);
        if lvl.price > max_cross_px {
            break;
        }
        ca_prices[ca_len] = lvl.price;
        ca_qtys[ca_len] = lvl.total_qty;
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

    let mut cum_demand = 0u64;
    let mut k = 0usize;
    while k < cb_len {
        cum_demand = cum_demand.saturating_add(cb_qtys[k]);
        k += 1;
    }
    let mut cum_supply = 0u64;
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
            cum_demand = cum_demand.saturating_sub(cb_qtys[b_tail]);
        }
        while a_head < ca_len && ca_prices[a_head] <= p {
            cum_supply = cum_supply.saturating_add(ca_qtys[a_head]);
            a_head += 1;
        }
        let vol = cum_demand.min(cum_supply);
        if vol > 0 {
            let imb = cum_demand.abs_diff(cum_supply);
            if vol > best_vol || (vol == best_vol && imb < best_imbalance) {
                best_vol = vol;
                best_imbalance = imb;
                best_min_price = p;
                best_max_price = p;
                best_demand = cum_demand;
                best_supply = cum_supply;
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

    let quote_ledger = storage::get_address(KEY_QUOTE_LEDGER).ok_or(-10)?;
    let escrow_id = storage::get_address(KEY_ESCROW_ID).ok_or(-10)?;

    // Shared LULD Crash / Spike Circuit Breaker check before executing fills!
    if let Some((reason, _lower_px, _upper_px)) = mkt_cb.check_price_band(clearing_price) {
        // Persist ingested trees first so `unlink_and_refund_single_order` unlinks cleanly in reverse
        store_tree(mkt.market_idx, true, &bid_tree);
        store_tree(mkt.market_idx, false, &ask_tree);

        let mut swept_cnt = 0u64;
        let mut r = ingested_len;
        while r > 0 {
            r -= 1;
            let oid = ingested_ids[r];
            if let Some(mut ord) = load_order(oid) {
                if ord.status == STATUS_ACTIVE && ord.rem_qty > 0 {
                    let trader = ord.trader;
                    let (ref_lots, ref_fiat) =
                        unlink_and_refund_single_order(mkt, &mut ord, &quote_ledger, &escrow_id)?;
                    swept_cnt += 1;
                    let mut ev = [0u8; 16];
                    ev[0..8].copy_from_slice(&ref_lots.to_be_bytes());
                    ev[8..16].copy_from_slice(&ref_fiat.to_be_bytes());
                    events::emit(
                        &[
                            EV_BET_ORDER_CANCELLED,
                            mkt.event_id,
                            u64_topic(oid),
                            addr_topic(&trader),
                        ],
                        &ev,
                    );
                }
            }
        }

        let ref_px = mkt_cb.reference_price;
        mkt_cb.trip_auto(
            mkt.event_id,
            current_block,
            reason,
            ref_px,
            clearing_price,
            swept_cnt,
            0,
        );
        save_mkt_cb(&mkt.event_id, &mkt_cb);
        mkt.last_match_block = current_block;
        store_market(mkt);
        return Ok(0);
    }

    let matched_vol = with_match_scratch(|ms| -> Result<u64, i32> {
        let b_orders = &mut ms.b_orders;
        let a_orders = &mut ms.a_orders;
        let b_lvls = &mut ms.b_lvls;
        let a_lvls = &mut ms.a_lvls;
        let b_fills = &mut ms.b_fills;
        let a_fills = &mut ms.a_fills;

        let b_cnt = load_crossing_cohorts(&bid_tree, clearing_price, best_vol, b_orders, b_lvls);
        let a_cnt = load_crossing_cohorts(&ask_tree, clearing_price, best_vol, a_orders, a_lvls);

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

    mkt_cb.update_reference(clearing_price);
    save_mkt_cb(&mkt.event_id, &mkt_cb);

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
    let mut idx = total_mkts.saturating_sub(240).max(1);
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

fn compute_trader_settlement_payout(mkt: &MarketState, pos: &TraderPosition) -> u64 {
    match mkt.final_outcome {
        OUTCOME_YES => pos.long_lots * LOT_PAYOUT_UNITS,
        OUTCOME_NO => pos.short_lots * LOT_PAYOUT_UNITS,
        OUTCOME_VOID => {
            let vpx = mkt.void_settle_price_bps.clamp(PRICE_MIN_BPS, PRICE_MAX_BPS);
            pos.long_lots * vpx + pos.short_lots * (LOT_PAYOUT_UNITS - vpx)
        }
        _ => 0,
    }
}

fn settle_event_internal(mkt: &mut MarketState, final_outcome: u8) -> Result<u64, i32> {
    if mkt.status == MKT_SETTLED {
        return Ok(mkt.total_settled_payout);
    }
    if !matches!(final_outcome, OUTCOME_YES | OUTCOME_NO | OUTCOME_VOID) {
        return Err(ERR_ORACLE_NOT_FINALIZED);
    }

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
    mkt.final_outcome = final_outcome;
    if mkt.void_settle_price_bps == 0 {
        mkt.void_settle_price_bps = mkt.oracle_prob_bps.clamp(PRICE_MIN_BPS, PRICE_MAX_BPS);
    }

    // 3. Auto-push full escrowed pot directly to winners!
    let push_limit = mkt.trader_count.min(MAX_AUTO_PUSH_SETTLE);
    let mut t_idx = 0u64;
    let mut distributed = 0u64;
    while t_idx < push_limit {
        if let Some(trader) = storage::get_address(mkt_trader_idx_key(mkt.market_idx, t_idx).as_slice())
        {
            let mut pos = load_position(mkt.market_idx, &trader);
            if pos.settled_claimed == 0 {
                // Annihilate any self-paired lots unlocked by order cancellation first
                let annih = pos.long_lots.min(pos.short_lots);
                let mut total_pay = 0u64;
                if annih > 0 {
                    pos.long_lots -= annih;
                    pos.short_lots -= annih;
                    mkt.open_pairs = mkt.open_pairs.saturating_sub(annih);
                    total_pay = total_pay.saturating_add(annih * LOT_PAYOUT_UNITS);
                }

                let win_pay = compute_trader_settlement_payout(mkt, &pos);
                let cleared_lots = pos.long_lots.max(pos.short_lots);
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
                    ev[0] = final_outcome;
                    ev[8..16].copy_from_slice(&total_pay.to_be_bytes());
                    events::emit(
                        &[EV_PAYOUT_CLAIMED, mkt.event_id, addr_topic(&trader)],
                        &ev,
                    );
                }
                let _ = cleared_lots;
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
    ev[0] = final_outcome;
    ev[8..16].copy_from_slice(&distributed.to_be_bytes());
    ev[16..24].copy_from_slice(&context::block_number().to_be_bytes());
    events::emit(&[EV_BET_MARKET_SETTLED, mkt.event_id], &ev);

    Ok(distributed)
}

fn handle_settle_event_market(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let event_id = args.bytes32(0).ok_or(-3)?;
    let mut mkt = load_market_by_event(&event_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    if mkt.status == MKT_SETTLED {
        ret::write_u64_word(mkt.total_settled_payout);
        return Ok(());
    }
    let ver = query_oracle_verification(&mkt.oracle_addr, &event_id)?;
    if ver.status != ORACLE_STATUS_FINALIZED {
        return Err(ERR_ORACLE_NOT_FINALIZED);
    }
    let paid = settle_event_internal(&mut mkt, ver.final_outcome)?;
    ret::write_u64_word(paid);
    Ok(())
}

fn handle_claim_payout(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, caller) = ensure_initialized_and_valid_caller()?;
    let event_id = args.bytes32(0).ok_or(-3)?;
    let mut mkt = load_market_by_event(&event_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    if mkt.status != MKT_SETTLED {
        let ver = query_oracle_verification(&mkt.oracle_addr, &event_id)?;
        if ver.status != ORACLE_STATUS_FINALIZED {
            return Err(ERR_ORACLE_NOT_FINALIZED);
        }
        let _ = settle_event_internal(&mut mkt, ver.final_outcome)?;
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
    total_pay = total_pay.saturating_add(compute_trader_settlement_payout(&mkt, &pos));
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

fn live_projected_mkt_cb(mkt: &MarketState, current_block: u64) -> (CircuitBreakerState, bool) {
    let global_cb = load_global_cb();
    let mut mkt_cb = load_mkt_cb(mkt);
    let ora_shock = query_oracle_shock_block(&mkt.oracle_addr, &mkt.event_id);
    let (lwc_shock, lwc_kind, lwc_danger) =
        query_lwc_shock_state(&mkt.shock_source_addr, mkt.shock_match_id);
    let shock_blk = ora_shock.max(lwc_shock);

    if mkt_cb.enabled && shock_blk > mkt_cb.last_external_shock_block {
        let dur = (mkt_cb.cooldown_blocks.max(1)) as u64;
        let until = shock_blk.saturating_add(dur);
        if until > mkt_cb.halt_until_block {
            mkt_cb.halt_until_block = until;
        }
        mkt_cb.last_reason = reason_from_soccer_shock_kind(
            if lwc_shock >= ora_shock { lwc_kind } else { 0 },
            lwc_danger,
        );
        mkt_cb.last_trip_block = shock_blk;
        mkt_cb.last_external_shock_block = shock_blk;
    }
    if lwc_danger && mkt_cb.enabled {
        let min_until = current_block.saturating_add(1);
        if mkt_cb.halt_until_block < min_until {
            mkt_cb.halt_until_block = min_until;
        }
        mkt_cb.last_reason = CB_REASON_MATCH_PENALTY;
    }

    let halted = global_cb.is_halted(current_block) || mkt_cb.is_halted(current_block) || lwc_danger;
    if global_cb.is_halted(current_block) && !mkt_cb.is_halted(current_block) {
        mkt_cb.last_reason = global_cb.last_reason;
        mkt_cb.halt_until_block = global_cb.halt_until_block;
        mkt_cb.manual_halt = global_cb.manual_halt;
    }
    (mkt_cb, halted)
}

fn encode_market_summary_row(mkt: &MarketState, out: &mut [u8]) -> usize {
    // Live-read oracle verification if active so UI always sees freshest probability!
    let (live_prob, live_seq, ora_status) =
        if let Ok(ver) = query_oracle_verification(&mkt.oracle_addr, &mkt.event_id) {
            (ver.current_prob_bps, ver.prob_seq, ver.status)
        } else {
            (mkt.oracle_prob_bps, mkt.oracle_prob_seq, ORACLE_STATUS_ACTIVE)
        };

    let current_block = context::block_number();
    let (proj_cb, cb_halted) = if mkt.status == MKT_ACTIVE {
        live_projected_mkt_cb(mkt, current_block)
    } else {
        (load_mkt_cb(mkt), false)
    };
    let flags_byte = u8::from(mkt.shock_source_addr != [0u8; 20])
        | (if cb_halted { 0x02 } else { 0 })
        | ((proj_cb.last_reason & 0x0f) << 4);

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

    // Fixed 160-byte summary row
    out[0..2].copy_from_slice(&mkt.market_idx.to_be_bytes());
    out[2] = mkt.status;
    out[3] = mkt.final_outcome;
    out[4] = mkt.oracle_reporter_count;
    out[5] = mkt.oracle_quorum_m;
    out[6] = ora_status;
    out[7] = flags_byte;
    out[8..40].copy_from_slice(&mkt.event_id);
    out[40..60].copy_from_slice(&mkt.oracle_addr);
    out[60..64].copy_from_slice(&(proj_cb.last_external_shock_block as u32).to_be_bytes());
    out[64..72].copy_from_slice(&live_prob.to_be_bytes());
    out[72..80].copy_from_slice(&net_return_bps_from_price(live_prob).to_be_bytes());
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
    160
}

fn handle_get_markets_overview(_args: &CalldataReader) -> Result<(), i32> {
    let total = storage::get_u64(KEY_MARKET_COUNT) as u16;
    let locked = storage::get_u64(KEY_LOCKED_ESCROW);
    let ord_seq = storage::get_u64(KEY_ORDER_SEQ);

    with_view_scratch(|out| {
        out[0..8].copy_from_slice(&(total as u64).to_be_bytes());
        out[8..16].copy_from_slice(&locked.to_be_bytes());
        out[16..24].copy_from_slice(&ord_seq.to_be_bytes());
        out[24..32].copy_from_slice(&context::block_number().to_be_bytes());
        let mut pos = 32usize;
        let mut idx = total.saturating_sub(240).max(1);
        while idx <= total && pos + 160 <= out.len() {
            if let Some(mkt) = load_market(idx) {
                pos += encode_market_summary_row(&mkt, &mut out[pos..]);
            }
            idx += 1;
        }
        ret::write_abi_bytes(&out[..pos]);
    });
    Ok(())
}

fn handle_get_market_snapshot(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let Some(mkt) = load_market_by_event(&event_id) else {
        ret::write_abi_bytes(&[]);
        return Ok(());
    };

    let bid_tree = load_tree(mkt.market_idx, true);
    let ask_tree = load_tree(mkt.market_idx, false);

    with_view_scratch(|out| {
        let mut pos = encode_market_summary_row(&mkt, out);

        // Up to 24 Bid levels + up to 24 Ask levels (`[price:8][net_return_bps:8][total_qty:8][order_cnt:8]` = 32B)
        let mut b_cnt = 0u16;
        let b_cnt_off = pos;
        pos += 4; // `[bid_lvl_cnt:2][ask_lvl_cnt:2]`
        let p_cnt_off = pos;
        pos += 4; // `[pending_cnt:2][pad:2]`

        let mut cur = bid_tree.best_head;
        while cur != NONE_LVL && b_cnt < 24 && pos + 32 <= out.len() {
            let n = bid_tree.node(cur);
            out[pos..pos + 8].copy_from_slice(&n.price.to_be_bytes());
            out[pos + 8..pos + 16]
                .copy_from_slice(&net_return_bps_from_price(n.price).to_be_bytes());
            out[pos + 16..pos + 24].copy_from_slice(&n.total_qty.to_be_bytes());
            out[pos + 24..pos + 32].copy_from_slice(&(n.order_count as u64).to_be_bytes());
            pos += 32;
            b_cnt += 1;
            cur = n.next_worse;
        }

        let mut a_cnt = 0u16;
        cur = ask_tree.best_head;
        while cur != NONE_LVL && a_cnt < 24 && pos + 32 <= out.len() {
            let n = ask_tree.node(cur);
            out[pos..pos + 8].copy_from_slice(&n.price.to_be_bytes());
            out[pos + 8..pos + 16]
                .copy_from_slice(&net_return_bps_from_price(n.price).to_be_bytes());
            out[pos + 16..pos + 24].copy_from_slice(&n.total_qty.to_be_bytes());
            out[pos + 24..pos + 32].copy_from_slice(&(n.order_count as u64).to_be_bytes());
            pos += 32;
            a_cnt += 1;
            cur = n.next_worse;
        }

        // Up to 24 pending orders (`[order_id:8][trader:20][side:1][pad:3][price:8][rem_qty:8][close_qty:8][blk:8]` = 64B)
        let mut p_cnt = 0u16;
        let mut p_oid = mkt.pending_head;
        while p_oid != NONE_ORD && p_cnt < 24 && pos + 64 <= out.len() {
            let Some(ord) = load_order(p_oid) else {
                break;
            };
            out[pos..pos + 8].copy_from_slice(&ord.order_id.to_be_bytes());
            out[pos + 8..pos + 28].copy_from_slice(&ord.trader);
            out[pos + 28] = ord.side;
            out[pos + 29..pos + 32].copy_from_slice(&[ord.flags, 0, 0]);
            out[pos + 32..pos + 40].copy_from_slice(&ord.price_bps.to_be_bytes());
            out[pos + 40..pos + 48].copy_from_slice(&ord.rem_qty.to_be_bytes());
            out[pos + 48..pos + 56].copy_from_slice(&ord.rem_close_qty.to_be_bytes());
            out[pos + 56..pos + 64].copy_from_slice(&ord.block_number.to_be_bytes());
            pos += 64;
            p_cnt += 1;
            p_oid = ord.next_order_id;
        }

        out[b_cnt_off..b_cnt_off + 2].copy_from_slice(&b_cnt.to_be_bytes());
        out[b_cnt_off + 2..b_cnt_off + 4].copy_from_slice(&a_cnt.to_be_bytes());
        out[p_cnt_off..p_cnt_off + 2].copy_from_slice(&p_cnt.to_be_bytes());

        ret::write_abi_bytes(&out[..pos]);
    });
    Ok(())
}

fn handle_get_trader_portfolio(args: &CalldataReader) -> Result<(), i32> {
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

        // 1. Positions across all markets (`[event_id:32][mkt_idx:2][status:1][outcome:1][pad:4][64B pos]` = 104B)
        let mut p_rows = 0u16;
        let mut m_idx = total_mkts.saturating_sub(240).max(1);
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
                    out[pos + 35] = mkt.final_outcome;
                    out[pos + 36..pos + 40].copy_from_slice(&[0, 0, 0, 0]);
                    let mut pb = [0u8; POSITION_RECORD_BYTES];
                    let _ = storage::get_into(position_key(m_idx, &trader).as_slice(), &mut pb);
                    out[pos + 40..pos + 104].copy_from_slice(&pb);
                    pos += 104;
                    p_rows += 1;
                }
            }
            m_idx += 1;
        }

        // 2. Trader's open orders (scan recent orders up to 256)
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
                    out[pos + 42..pos + 48].copy_from_slice(&[ord.flags, 0, 0, 0, 0, 0]);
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
    let event_id = args.bytes32(0).ok_or(-3)?;
    let trader = args.address(1).ok_or(-3)?;
    let Some(mkt) = load_market_by_event(&event_id) else {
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
    let order_id = args.u64(0).ok_or(-3)?;
    let mut b = [0u8; ORDER_RECORD_BYTES];
    let _ = storage::get_into(order_key(order_id).as_slice(), &mut b);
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

fn handle_get_market_circuit_breaker(args: &CalldataReader) -> Result<(), i32> {
    let event_id = args.bytes32(0).ok_or(-3)?;
    let current_block = context::block_number();
    let Some(mkt) = load_market_by_event(&event_id) else {
        let view = CircuitBreakerState::default_betting().encode_view_bytes(current_block);
        ret::write_abi_bytes(&view);
        return Ok(());
    };
    let (proj_cb, halted) = live_projected_mkt_cb(&mkt, current_block);
    let mut view = proj_cb.encode_view_bytes(current_block);
    view[0] = u8::from(halted && mkt.status == MKT_ACTIVE);
    ret::write_abi_bytes(&view);
    Ok(())
}

fn handle_get_global_circuit_breaker(_args: &CalldataReader) -> Result<(), i32> {
    let cb = load_global_cb();
    let view = cb.encode_view_bytes(context::block_number());
    ret::write_abi_bytes(&view);
    Ok(())
}

fn handle_configure_market_cb(args: &CalldataReader) -> Result<(), i32> {
    let _caller = ensure_bx_governance()?;
    let event_id = args.bytes32(0).ok_or(-3)?;
    let enabled = args.bool(1).ok_or(-3)?;
    let max_drop_bps = args.u64(2).ok_or(-3)?.min(9_500) as u16;
    let max_spike_bps = args.u64(3).ok_or(-3)?.min(50_000) as u16;
    let cooldown_blocks = args.u64(4).ok_or(-3)?.clamp(1, 100_000) as u32;
    let mkt = load_market_by_event(&event_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    let mut cb = load_mkt_cb(&mkt);
    cb.configure(
        event_id,
        enabled,
        max_drop_bps,
        max_spike_bps,
        cooldown_blocks,
    );
    save_mkt_cb(&event_id, &cb);
    ret::write_bool(true);
    Ok(())
}

fn handle_trigger_market_cb(args: &CalldataReader) -> Result<(), i32> {
    let _caller = ensure_bx_governance()?;
    let event_id = args.bytes32(0).ok_or(-3)?;
    let cooldown_blocks = args.u64(1).ok_or(-3)?;
    let reason = args.u64(2).unwrap_or(3) as u8;
    let mkt = load_market_by_event(&event_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    let mut cb = load_mkt_cb(&mkt);
    cb.trip_manual(event_id, context::block_number(), cooldown_blocks, reason);
    save_mkt_cb(&event_id, &cb);
    ret::write_bool(true);
    Ok(())
}

fn handle_resume_market_trading(args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_bx_governance()?;
    let event_id = args.bytes32(0).ok_or(-3)?;
    let mkt = load_market_by_event(&event_id).ok_or(ERR_MARKET_NOT_FOUND)?;
    let mut cb = load_mkt_cb(&mkt);
    cb.resume(event_id, &caller, context::block_number());
    save_mkt_cb(&event_id, &cb);
    ret::write_bool(true);
    Ok(())
}

fn handle_trigger_global_cb(args: &CalldataReader) -> Result<(), i32> {
    let _caller = ensure_bx_governance()?;
    let cooldown_blocks = args.u64(0).ok_or(-3)?;
    let reason = args.u64(1).unwrap_or(3) as u8;
    let mut cb = load_global_cb();
    cb.trip_manual([0u8; 32], context::block_number(), cooldown_blocks, reason);
    cb.save(KEY_GLOBAL_CB);
    ret::write_bool(true);
    Ok(())
}

fn handle_resume_global_trading(_args: &CalldataReader) -> Result<(), i32> {
    let caller = ensure_bx_governance()?;
    let mut cb = load_global_cb();
    cb.resume([0u8; 32], &caller, context::block_number());
    cb.save(KEY_GLOBAL_CB);
    ret::write_bool(true);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::governance::ERR_UNAPPROVED_CODE_HASH;
    use hps_sdk::keccak::keccak256;
    use hps_sdk::mock;

    const REG_ADDR: [u8; 20] = [0x11; 20];
    const HFS_REG_ADDR: [u8; 20] = [0x12; 20];
    const QUOTE_LEDGER: [u8; 20] = [0x22; 20];
    const ESCROW_ID: [u8; 20] = [0x33; 20];
    const APPROVED_ORACLE: [u8; 20] = [0x44; 20];
    const FAKE_ORACLE: [u8; 20] = [0x45; 20];
    const BX_ADDR: [u8; 20] = [0x55; 20];

    const ALICE_BUYER: [u8; 20] = [0xA1; 20];
    const BOB_SELLER: [u8; 20] = [0xB1; 20];
    const CAROL_BUYER2: [u8; 20] = [0xC1; 20];
    const DAVE_SELLER2: [u8; 20] = [0xD1; 20];

    const ORACLE_CODE_HASH: [u8; 32] = [0x77; 32];
    const LWC_CODE_HASH: [u8; 32] = [0x79; 32];
    const MOCK_LWC_ADDR: [u8; 20] = [0x49; 20];
    const FAKE_CODE_HASH: [u8; 32] = [0x88; 32];

    fn mock_registry(cd: &[u8]) -> i32 {
        if cd.len() >= 36 && cd[0..4] == selector("isValidIdentity(address)") {
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&cd[16..36]);
            let ok = matches!(
                addr,
                ESCROW_ID | ALICE_BUYER | BOB_SELLER | CAROL_BUYER2 | DAVE_SELLER2
            );
            ret::write_bool(ok);
            return 32;
        }
        -1
    }

    fn mock_hfs_registry(cd: &[u8]) -> i32 {
        if cd.len() >= 68 && cd[0..4] == selector("allowedAbiVersion(bytes32,bytes32)") {
            let mut type_id = [0u8; 32];
            let mut ch = [0u8; 32];
            type_id.copy_from_slice(&cd[4..36]);
            ch.copy_from_slice(&cd[36..68]);
            if (type_id == HFS_TYPE_EVENT_ORACLE && ch == ORACLE_CODE_HASH)
                || (type_id == HFS_TYPE_LEXI_WORLD_CUP && ch == LWC_CODE_HASH)
            {
                ret::write_u64_word(1);
            } else {
                ret::write_u64_word(0);
            }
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
            let mut ab = [0u8; 8];
            ab.copy_from_slice(&cd[92..100]);
            let amt = u64::from_be_bytes(ab);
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
            let mut ab = [0u8; 8];
            ab.copy_from_slice(&cd[60..68]);
            let amt = u64::from_be_bytes(ab);
            let k = KeyBuilder::<32>::new().push(b"bal:").push(&who);
            storage::set_u64(k.as_slice(), storage::get_u64(k.as_slice()) + amt);
            ret::write_bool(true);
            return 32;
        }
        -1
    }

    fn mock_oracle(cd: &[u8]) -> i32 {
        // Test control: `setEvent(bytes32,uint64,uint64,uint64,uint64,uint64)`
        // (status, rep_cnt, quorum_m, prob_bps, total_bond) + `setOutcome(bytes32,uint64)`
        if cd.len() >= 196
            && cd[0..4] == selector("setEvent(bytes32,uint64,uint64,uint64,uint64,uint64)")
        {
            let (_, r) = CalldataReader::parse(cd).unwrap();
            let eid = r.bytes32(0).unwrap();
            let mut b = [0u8; ORACLE_VER_BYTES];
            b[0] = 1;
            b[1] = r.u64(1).unwrap() as u8;
            b[2] = r.u64(2).unwrap() as u8;
            b[3] = r.u64(3).unwrap() as u8;
            let prob = r.u64(4).unwrap();
            let bond = r.u64(5).unwrap();
            b[8..16].copy_from_slice(&prob.to_be_bytes());
            b[32..40].copy_from_slice(&1u64.to_be_bytes());
            b[72..80].copy_from_slice(&bond.to_be_bytes());
            storage::set(&eid, &b);
            ret::write_bool(true);
            return 32;
        }
        if cd.len() >= 68 && cd[0..4] == selector("setProb(bytes32,uint64)") {
            let (_, r) = CalldataReader::parse(cd).unwrap();
            let eid = r.bytes32(0).unwrap();
            let prob = r.u64(1).unwrap();
            let mut b = [0u8; ORACLE_VER_BYTES];
            let _ = storage::get_into(&eid, &mut b);
            let seq = u64::from_be_bytes(b[32..40].try_into().unwrap()) + 1;
            b[8..16].copy_from_slice(&prob.to_be_bytes());
            b[32..40].copy_from_slice(&seq.to_be_bytes());
            storage::set(&eid, &b);
            ret::write_bool(true);
            return 32;
        }
        if cd.len() >= 68 && cd[0..4] == selector("setOutcome(bytes32,uint64)") {
            let (_, r) = CalldataReader::parse(cd).unwrap();
            let eid = r.bytes32(0).unwrap();
            let outcome = r.u64(1).unwrap() as u8;
            let mut b = [0u8; ORACLE_VER_BYTES];
            let _ = storage::get_into(&eid, &mut b);
            b[1] = ORACLE_STATUS_FINALIZED;
            b[4] = outcome;
            storage::set(&eid, &b);
            ret::write_bool(true);
            return 32;
        }
        if cd.len() >= 36 && cd[0..4] == selector("getEventVerification(bytes32)") {
            let mut eid = [0u8; 32];
            eid.copy_from_slice(&cd[4..36]);
            let mut b = [0u8; ORACLE_VER_BYTES];
            let _ = storage::get_into(&eid, &mut b);
            ret::write_abi_bytes(&b);
            return 160;
        }
        -1
    }

    fn setup_env() {
        mock::reset();
        mock::set_self_address(BX_ADDR);
        mock::register_hps(REG_ADDR, mock_registry);
        mock::register_hps(HFS_REG_ADDR, mock_hfs_registry);
        mock::register_hps(QUOTE_LEDGER, mock_ledger);
        mock::register_hps_with_code_hash(APPROVED_ORACLE, ORACLE_CODE_HASH, mock_oracle);
        mock::register_hps_with_code_hash(FAKE_ORACLE, FAKE_CODE_HASH, mock_oracle);
        mock::register_hps(BX_ADDR, dispatch_calldata);

        for (who, amt) in [
            (ESCROW_ID, 50_000_000u64), // $5,000 unencumbered bankroll pool
            (ALICE_BUYER, 10_000_000u64), // $1,000.00
            (BOB_SELLER, 10_000_000u64), // $1,000.00
            (CAROL_BUYER2, 10_000_000u64), // $1,000.00
            (DAVE_SELLER2, 10_000_000u64), // $1,000.00
        ] {
            let cd = CallEncoder::<96>::new(selector("mint(address,uint64)"))
                .push_address(&who)
                .push_u64(amt);
            mock::transact_as(who, QUOTE_LEDGER, cd.as_slice()).unwrap();
        }

        mock::set_block_number(10);
        let init_cd =
            CallEncoder::<160>::new(selector("initialize(address,address,address,address)"))
                .push_address(&REG_ADDR)
                .push_address(&HFS_REG_ADDR)
                .push_address(&QUOTE_LEDGER)
                .push_address(&ESCROW_ID);
        mock::transact_as(ESCROW_ID, BX_ADDR, init_cd.as_slice()).unwrap();
    }

    fn bal(who: [u8; 20]) -> u64 {
        let cd = CallEncoder::<64>::new(selector("balanceOf(address)")).push_address(&who);
        let r = mock::transact_as(who, QUOTE_LEDGER, cd.as_slice()).unwrap();
        u64::from_be_bytes(r[24..32].try_into().unwrap())
    }

    fn seed_oracle_event(
        oracle: [u8; 20],
        eid: [u8; 32],
        rep_cnt: u64,
        quorum: u64,
        prob: u64,
        bond: u64,
    ) {
        let cd = CallEncoder::<224>::new(selector(
            "setEvent(bytes32,uint64,uint64,uint64,uint64,uint64)",
        ))
        .push_bytes32(&eid)
        .push_u64(ORACLE_STATUS_ACTIVE as u64)
        .push_u64(rep_cnt)
        .push_u64(quorum)
        .push_u64(prob)
        .push_u64(bond);
        mock::transact_as(ESCROW_ID, oracle, cd.as_slice()).unwrap();
    }

    #[test]
    fn test_mandatory_event_oracle_gate_rejects_unverified_or_weak_oracles() {
        setup_env();
        let ev_id = keccak256(b"SUBSEA_CABLE_SLA_Q4");
        seed_oracle_event(FAKE_ORACLE, ev_id, 3, 2, 4_000, 6_000_000);

        // 1. Unapproved oracle WASM code_hash MUST be rejected!
        let list_fake = CallEncoder::<96>::new(selector("listEventMarket(bytes32,address)"))
            .push_bytes32(&ev_id)
            .push_address(&FAKE_ORACLE);
        assert_eq!(
            mock::transact_as(ALICE_BUYER, BX_ADDR, list_fake.as_slice()),
            Err(ERR_UNAPPROVED_CODE_HASH)
        );

        // 2. Approved oracle WASM with unregistered event MUST be rejected!
        let list_ok = CallEncoder::<96>::new(selector("listEventMarket(bytes32,address)"))
            .push_bytes32(&ev_id)
            .push_address(&APPROVED_ORACLE);
        assert_eq!(
            mock::transact_as(ALICE_BUYER, BX_ADDR, list_ok.as_slice()),
            Err(ERR_INSECURE_EVENT_ORACLE)
        );

        // 3. Single-reporter (1-of-1) or unbonded oracle event MUST be rejected!
        seed_oracle_event(APPROVED_ORACLE, ev_id, 2, 2, 4_000, 6_000_000);
        assert_eq!(
            mock::transact_as(ALICE_BUYER, BX_ADDR, list_ok.as_slice()),
            Err(ERR_INSECURE_EVENT_ORACLE)
        );

        // 4. Valid 2-of-3 bonded EventOracle passes and lists Market #1!
        seed_oracle_event(APPROVED_ORACLE, ev_id, 3, 2, 4_000, 6_000_000);
        let res = mock::transact_as(ALICE_BUYER, BX_ADDR, list_ok.as_slice()).unwrap();
        assert_eq!(res[31], 1);
    }

    #[test]
    fn test_return_per_dollar_prefunding_secondary_exits_moving_oracle_and_settlement() {
        setup_env();
        let ev_id = keccak256(b"FED_MAS_CUT_25BPS");
        seed_oracle_event(APPROVED_ORACLE, ev_id, 3, 2, 4_000, 6_000_000);

        let list_cd = CallEncoder::<96>::new(selector("listEventMarket(bytes32,address)"))
            .push_bytes32(&ev_id)
            .push_address(&APPROVED_ORACLE);
        mock::transact_as(ALICE_BUYER, BX_ADDR, list_cd.as_slice()).unwrap();

        // Block 11:
        // - Alice places Bid by Return: wants >= +$1.50 net return per $1 invested (`15_000` bps -> P_bid = 4000 = $0.40/lot) for 100 lots.
        //   Prefunded wager debited immediately = 100 * 4000 = 400_000 ($40.00)!
        // - Bob places Ask by Return: willing to pay up to +$1.50 net return per $1 (`15_000` bps -> P_ask = 4000 -> Liability = 6000 = $0.60/lot) for 100 lots.
        //   Prefunded max liability debited immediately = 100 * 6000 = 600_000 ($60.00)!
        mock::set_block_number(11);
        let bid_cd = CallEncoder::<128>::new(selector("placeBidByReturn(bytes32,uint64,uint64)"))
            .push_bytes32(&ev_id)
            .push_u64(15_000)
            .push_u64(100);
        mock::transact_as(ALICE_BUYER, BX_ADDR, bid_cd.as_slice()).unwrap();
        assert_eq!(bal(ALICE_BUYER), 10_000_000 - 400_000);

        let ask_cd = CallEncoder::<128>::new(selector("placeAskByReturn(bytes32,uint64,uint64)"))
            .push_bytes32(&ev_id)
            .push_u64(15_000)
            .push_u64(100);
        mock::transact_as(BOB_SELLER, BX_ADDR, ask_cd.as_slice()).unwrap();
        assert_eq!(bal(BOB_SELLER), 10_000_000 - 600_000);
        assert_eq!(bal(ESCROW_ID), 50_000_000 + 1_000_000);

        // Block 12: Match market -> 100 lots match at P* = 4000 ($0.40, +$1.50/$1 return)!
        mock::set_block_number(12);
        let match_cd =
            CallEncoder::<64>::new(selector("matchMarket(bytes32)")).push_bytes32(&ev_id);
        let m1 = mock::transact_as(ESCROW_ID, BX_ADDR, match_cd.as_slice()).unwrap();
        assert_eq!(u64::from_be_bytes(m1[24..32].try_into().unwrap()), 100);
        assert_eq!(load_position(1, &ALICE_BUYER).long_lots, 100);
        assert_eq!(load_position(1, &BOB_SELLER).short_lots, 100);
        assert_eq!(load_market(1).unwrap().open_pairs, 100);

        // EventOracle updates live probability from 40.00% -> 60.00% (`6000` bps -> fair return drops to +$0.6666/$1)!
        let upd_prob = CallEncoder::<96>::new(selector("setProb(bytes32,uint64)"))
            .push_bytes32(&ev_id)
            .push_u64(6_000);
        mock::transact_as(ESCROW_ID, APPROVED_ORACLE, upd_prob.as_slice()).unwrap();

        // Block 13 — SECONDARY EXIT #1 (Prior Buyer Alice sells 60 of her 100 bought wagers at P = 6000 = $0.60/lot!):
        // Notice Alice pays $0.00 new cash (`bal(ALICE_BUYER)` unchanged on placement!), while Carol bids 60 lots @ 6000 ($36.00)!
        mock::set_block_number(13);
        let alice_sell =
            CallEncoder::<128>::new(selector("sellBoughtWager(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(6_000)
                .push_u64(60);
        mock::transact_as(ALICE_BUYER, BX_ADDR, alice_sell.as_slice()).unwrap();
        assert_eq!(bal(ALICE_BUYER), 9_600_000); // $0 extra debited!

        let carol_bid = CallEncoder::<128>::new(selector("placeBid(bytes32,uint64,uint64)"))
            .push_bytes32(&ev_id)
            .push_u64(6_000)
            .push_u64(60);
        mock::transact_as(CAROL_BUYER2, BX_ADDR, carol_bid.as_slice()).unwrap();

        // Block 14: Match -> Alice immediately receives 60 * 6000 = 360_000 ($36.00) cash, keeping 40 LONG lots!
        mock::set_block_number(14);
        mock::transact_as(ESCROW_ID, BX_ADDR, match_cd.as_slice()).unwrap();
        assert_eq!(bal(ALICE_BUYER), 9_600_000 + 360_000);
        assert_eq!(load_position(1, &ALICE_BUYER).long_lots, 40);
        assert_eq!(load_position(1, &CAROL_BUYER2).long_lots, 60);
        assert_eq!(load_market(1).unwrap().open_pairs, 100); // Open pairs invariant preserved!

        // Block 15 — SECONDARY EXIT #2 (Prior Seller Bob sells out of 50 of his 100 SHORT liabilities at P = 2500 = $0.25/lot!):
        // Suppose probability drops to 25%, Dave offers 50 lots @ P_ask = 2500 (escrowing 50 * 7500 = 375_000),
        // and Bob exits 50 SHORT lots via `closeShortLiability` ($0 new cash debited from Bob!).
        mock::set_block_number(15);
        let bob_close =
            CallEncoder::<128>::new(selector("closeShortLiability(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(2_500)
                .push_u64(50);
        mock::transact_as(BOB_SELLER, BX_ADDR, bob_close.as_slice()).unwrap();
        assert_eq!(bal(BOB_SELLER), 9_400_000); // $0 extra debited!

        let dave_ask = CallEncoder::<128>::new(selector("placeAsk(bytes32,uint64,uint64)"))
            .push_bytes32(&ev_id)
            .push_u64(2_500)
            .push_u64(50);
        mock::transact_as(DAVE_SELLER2, BX_ADDR, dave_ask.as_slice()).unwrap();

        // Block 16: Match -> Bob receives 50 * (10_000 - 2_500) = 375_000 ($37.50) back on 50 lots that originally cost him $30.00 liability!
        mock::set_block_number(16);
        mock::transact_as(ESCROW_ID, BX_ADDR, match_cd.as_slice()).unwrap();
        assert_eq!(bal(BOB_SELLER), 9_400_000 + 375_000);
        assert_eq!(load_position(1, &BOB_SELLER).short_lots, 50);
        assert_eq!(load_position(1, &DAVE_SELLER2).short_lots, 50);
        assert_eq!(load_market(1).unwrap().open_pairs, 100);
        assert_eq!(
            storage::get_u64(KEY_LOCKED_ESCROW),
            100 * LOT_PAYOUT_UNITS
        );
        assert_eq!(bal(ESCROW_ID), 50_000_000 + 100 * LOT_PAYOUT_UNITS);

        // Block 20: EventOracle finalizes outcome = OUTCOME_YES (1)!
        // Remaining LONG holders: Alice (40 lots -> $40.00 = 400_000) + Carol (60 lots -> $60.00 = 600_000) = 1_000_000 ($100.00 full pot)!
        mock::set_block_number(20);
        let fin_ora = CallEncoder::<96>::new(selector("setOutcome(bytes32,uint64)"))
            .push_bytes32(&ev_id)
            .push_u64(OUTCOME_YES as u64);
        mock::transact_as(ESCROW_ID, APPROVED_ORACLE, fin_ora.as_slice()).unwrap();

        let settle_cd =
            CallEncoder::<64>::new(selector("settleEventMarket(bytes32)")).push_bytes32(&ev_id);
        let paid_out = mock::transact_as(ESCROW_ID, BX_ADDR, settle_cd.as_slice()).unwrap();
        assert_eq!(
            u64::from_be_bytes(paid_out[24..32].try_into().unwrap()),
            1_000_000
        );

        // Verify 100% of escrowed pot went to winners and ZERO locked escrow dust remains!
        assert_eq!(bal(ALICE_BUYER), 9_960_000 + 400_000); // $1,036.00 (+$36 realized + $40 settlement - $40 stake = +$36 + $24 = +$60 total profit!)
        assert_eq!(bal(CAROL_BUYER2), (10_000_000 - 360_000) + 600_000); // $1,024.00 (+$24 profit!)
        assert_eq!(storage::get_u64(KEY_LOCKED_ESCROW), 0);
        assert_eq!(bal(ESCROW_ID), 50_000_000); // Exact initial unencumbered bankroll restored!
    }

    #[test]
    fn test_seller_wins_full_escrowed_pot_when_event_does_not_occur() {
        setup_env();
        let ev_id = keccak256(b"TYPHOON_CAT4_LANDFALL");
        seed_oracle_event(APPROVED_ORACLE, ev_id, 3, 2, 2_500, 6_000_000);

        let list_cd = CallEncoder::<96>::new(selector("listEventMarket(bytes32,address)"))
            .push_bytes32(&ev_id)
            .push_address(&APPROVED_ORACLE);
        mock::transact_as(ALICE_BUYER, BX_ADDR, list_cd.as_slice()).unwrap();

        // Block 11: Alice bids 80 lots wanting +$3.00/$1 return (`30_000` bps -> P = 2500 -> $20.00 stake)
        // Bob asks 80 lots willing to pay +$3.00/$1 (`30_000` bps -> P = 2500 -> $60.00 liability)
        // Plus Carol leaves an UNMATCHED resting bid @ P = 1500 for 40 lots ($6.00 escrowed)
        mock::set_block_number(11);
        mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeBidByReturn(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(30_000)
                .push_u64(80)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            BOB_SELLER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeAskByReturn(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(30_000)
                .push_u64(80)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            CAROL_BUYER2,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeBid(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(1_500)
                .push_u64(40)
                .as_slice(),
        )
        .unwrap();

        mock::set_block_number(12);
        let match_cd =
            CallEncoder::<64>::new(selector("matchMarket(bytes32)")).push_bytes32(&ev_id);
        mock::transact_as(ESCROW_ID, BX_ADDR, match_cd.as_slice()).unwrap();

        // Event does NOT occur (`OUTCOME_NO = 2`) -> Carol's resting bid is refunded ($6.00),
        // and Seller Bob wins the FULL escrowed pot ($20.00 Alice stake + $60.00 Bob liability = $80.00 = 800_000)!
        mock::set_block_number(18);
        mock::transact_as(
            ESCROW_ID,
            APPROVED_ORACLE,
            CallEncoder::<96>::new(selector("setOutcome(bytes32,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(OUTCOME_NO as u64)
                .as_slice(),
        )
        .unwrap();

        mock::transact_as(
            ESCROW_ID,
            BX_ADDR,
            CallEncoder::<64>::new(selector("settleEventMarket(bytes32)"))
                .push_bytes32(&ev_id)
                .as_slice(),
        )
        .unwrap();

        assert_eq!(bal(CAROL_BUYER2), 10_000_000); // Unfilled bid 100% refunded!
        assert_eq!(bal(ALICE_BUYER), 10_000_000 - 200_000); // Lost $20 wager
        assert_eq!(bal(BOB_SELLER), (10_000_000 - 600_000) + 800_000); // Won +$20 ($80 full pot received!)
        assert_eq!(storage::get_u64(KEY_LOCKED_ESCROW), 0);
        assert_eq!(bal(ESCROW_ID), 50_000_000);
    }

    #[test]
    fn test_closer_vs_closer_pair_annihilation_and_void_settlement() {
        setup_env();
        let ev_id = keccak256(b"CLOSER_ANNIHILATION_TEST");
        seed_oracle_event(APPROVED_ORACLE, ev_id, 3, 2, 5_000, 6_000_000);

        mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<96>::new(selector("listEventMarket(bytes32,address)"))
                .push_bytes32(&ev_id)
                .push_address(&APPROVED_ORACLE)
                .as_slice(),
        )
        .unwrap();

        // Block 11: Open 100 pairs @ P = 5000 (+$1.00/$1 return)
        mock::set_block_number(11);
        mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeBid(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(5_000)
                .push_u64(100)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            BOB_SELLER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeAsk(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(5_000)
                .push_u64(100)
                .as_slice(),
        )
        .unwrap();

        mock::set_block_number(12);
        let match_cd =
            CallEncoder::<64>::new(selector("matchMarket(bytes32)")).push_bytes32(&ev_id);
        mock::transact_as(ESCROW_ID, BX_ADDR, match_cd.as_slice()).unwrap();
        assert_eq!(load_market(1).unwrap().open_pairs, 100);

        // Block 13: Alice sells 60 LONG @ 6500 AND Bob closes 60 SHORT @ 6500 directly against each other!
        mock::set_block_number(13);
        mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("sellBoughtWager(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(6_500)
                .push_u64(60)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            BOB_SELLER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("closeShortLiability(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(6_500)
                .push_u64(60)
                .as_slice(),
        )
        .unwrap();

        // Block 14: 60 pairs annihilate -> open_pairs drops to 40, Escrow drops to 400_000!
        mock::set_block_number(14);
        mock::transact_as(ESCROW_ID, BX_ADDR, match_cd.as_slice()).unwrap();
        assert_eq!(load_market(1).unwrap().open_pairs, 40);
        assert_eq!(storage::get_u64(KEY_LOCKED_ESCROW), 40 * LOT_PAYOUT_UNITS);

        // Block 16: Event declared VOID (3) -> remaining 40 pairs settle at last mark 6500!
        mock::set_block_number(16);
        mock::transact_as(
            ESCROW_ID,
            APPROVED_ORACLE,
            CallEncoder::<96>::new(selector("setOutcome(bytes32,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(OUTCOME_VOID as u64)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            ESCROW_ID,
            BX_ADDR,
            CallEncoder::<64>::new(selector("settleEventMarket(bytes32)"))
                .push_bytes32(&ev_id)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(storage::get_u64(KEY_LOCKED_ESCROW), 0);
        assert_eq!(bal(ESCROW_ID), 50_000_000);
    }

    #[test]
    fn test_last_look_cancel_mev_defense_and_pro_rata_invariance() {
        setup_env();
        let ev_id = keccak256(b"MEV_INVARIANCE_BETTING");
        seed_oracle_event(APPROVED_ORACLE, ev_id, 3, 2, 4_000, 6_000_000);

        mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<96>::new(selector("listEventMarket(bytes32,address)"))
                .push_bytes32(&ev_id)
                .push_address(&APPROVED_ORACLE)
                .as_slice(),
        )
        .unwrap();

        // Block 11: Alice (60 lots) & Carol (40 lots) both bid @ 4000; Bob asks 50 lots @ 4000 (Order #3)
        mock::set_block_number(11);
        mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeBid(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(4_000)
                .push_u64(60)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            CAROL_BUYER2,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeBid(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(4_000)
                .push_u64(40)
                .as_slice(),
        )
        .unwrap();
        let r_bob = mock::transact_as(
            BOB_SELLER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeAsk(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(4_000)
                .push_u64(50)
                .as_slice(),
        )
        .unwrap();
        let bob_oid = u64::from_be_bytes(r_bob[24..32].try_into().unwrap());

        // Block 12: Bob tries to front-run `matchMarket` with `cancelOrder(bob_oid)`!
        // Last-Look guard settles sealed block-11 cohorts FIRST -> Bob's 50-lot Ask fills completely
        // (pro-rata: Alice gets 60*50/100 = 30 lots, Carol gets 40*50/100 = 20 lots) and cancel returns 0!
        mock::set_block_number(12);
        let cancel_res = mock::transact_as(
            BOB_SELLER,
            BX_ADDR,
            CallEncoder::<64>::new(selector("cancelOrder(uint64)"))
                .push_u64(bob_oid)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(u64::from_be_bytes(cancel_res[24..32].try_into().unwrap()), 0);
        assert_eq!(load_position(1, &ALICE_BUYER).long_lots, 30);
        assert_eq!(load_position(1, &CAROL_BUYER2).long_lots, 20);
        assert_eq!(load_position(1, &BOB_SELLER).short_lots, 50);
    }

    fn mock_lwc_engine(cd: &[u8]) -> i32 {
        if cd.len() >= 100
            && cd[0..4] == selector("setShockState(uint64,uint64,uint64)")
        {
            let (_, r) = CalldataReader::parse(cd).unwrap();
            let mid = r.u64(0).unwrap();
            let shock_blk = r.u64(1).unwrap();
            let kind_and_danger = r.u64(2).unwrap();
            let shock_kind = ((kind_and_danger >> 8) & 0xff) as u8;
            let danger = (kind_and_danger & 0xff) as u8;
            let k = KeyBuilder::<24>::new().push(b"shk:").push_u64_be(mid);
            let mut w = [0u8; 32];
            w[0..8].copy_from_slice(&mid.to_be_bytes());
            w[8..16].copy_from_slice(&shock_blk.to_be_bytes());
            w[24] = if shock_kind == 0 { 1 } else { shock_kind };
            w[25] = danger;
            storage::set(k.as_slice(), &w);
            ret::write_bool(true);
            return 32;
        }
        if cd.len() >= 36 && cd[0..4] == selector("getMatchShockState(uint64)") {
            let (_, r) = CalldataReader::parse(cd).unwrap();
            let mid = r.u64(0).unwrap();
            let k = KeyBuilder::<24>::new().push(b"shk:").push_u64_be(mid);
            let mut w = [0u8; 32];
            if storage::get_into(k.as_slice(), &mut w).unwrap_or(0) < 32 {
                w[0..8].copy_from_slice(&mid.to_be_bytes());
            }
            ret::write_word(&w);
            return 32;
        }
        -1
    }

    #[test]
    fn test_material_shock_sweeps_default_makers_while_preserving_keep_in_play() {
        setup_env();
        mock::register_hps_with_code_hash(MOCK_LWC_ADDR, LWC_CODE_HASH, mock_lwc_engine);

        let ev_id = keccak256(b"SLX_LWC_MKT_V1:BRA_ARG_HOME_WIN_90");
        mock::transact_as(
            ALICE_BUYER,
            APPROVED_ORACLE,
            CallEncoder::<256>::new(selector(
                "setEvent(bytes32,uint64,uint64,uint64,uint64,uint64)",
            ))
            .push_bytes32(&ev_id)
            .push_u64(ORACLE_STATUS_ACTIVE as u64)
            .push_u64(5)
            .push_u64(3)
            .push_u64(5_500)
            .push_u64(5_000_000)
            .as_slice(),
        )
        .unwrap();

        mock::set_block_number(100);
        mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<160>::new(selector(
                "listEventMarketWithSource(bytes32,address,address,uint64)",
            ))
            .push_bytes32(&ev_id)
            .push_address(&APPROVED_ORACLE)
            .push_address(&MOCK_LWC_ADDR)
            .push_u64(77)
            .as_slice(),
        )
        .unwrap();

        let alice_bal_before = call_balance_of(&QUOTE_LEDGER, &ALICE_BUYER).unwrap();
        // Block 100: Alice places default Bid (10 lots @ 5500, keepInPlay = false);
        // Carol places persistent Bid (10 lots @ 5400, keepInPlay = true)
        let r_alice = mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeBid(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(5_500)
                .push_u64(10)
                .as_slice(),
        )
        .unwrap();
        let alice_oid = u64::from_be_bytes(r_alice[24..32].try_into().unwrap());

        mock::transact_as(
            CAROL_BUYER2,
            BX_ADDR,
            CallEncoder::<160>::new(selector("placeBidWithFlags(bytes32,uint64,uint64,bool)"))
                .push_bytes32(&ev_id)
                .push_u64(5_400)
                .push_u64(10)
                .push_bool(true)
                .as_slice(),
        )
        .unwrap();

        // Block 101: Ingest both Makers onto active resting Bid tree
        mock::set_block_number(101);
        mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<64>::new(selector("matchMarket(bytes32)"))
                .push_bytes32(&ev_id)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(load_order(alice_oid).unwrap().status, STATUS_ACTIVE);

        // Block 105: Bob submits Ask 20 lots @ 5400 earlier in Block 105, and in the same Block 105
        // Argentina scores a Goal (`shock_blk = 105, shock_kind = 1` -> `CB_REASON_MATCH_GOAL = 4`)!
        mock::set_block_number(105);
        mock::transact_as(
            BOB_SELLER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeAsk(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(5_400)
                .push_u64(20)
                .as_slice(),
        )
        .unwrap();
        mock::transact_as(
            ALICE_BUYER,
            MOCK_LWC_ADDR,
            CallEncoder::<128>::new(selector("setShockState(uint64,uint64,uint64)"))
                .push_u64(77)
                .push_u64(105)
                .push_u64(1 << 8) // Goal (`shock_kind = 1`), danger = 0
                .as_slice(),
        )
        .unwrap();

        // Block 106 (within 2-block Goal Circuit-Breaker cooldown `[105..107)`):
        // 1. New order placement is REJECTED with `ERR_CIRCUIT_BREAKER_ACTIVE`, while Alice's pre-goal
        //    non-`keepInPlay` Bid is immediately swept & refunded 100%!
        // 2. `matchMarket` freezes matching during the cooldown (`vol == 0`).
        mock::set_block_number(106);
        let halted_place = mock::transact_as(
            BOB_SELLER,
            BX_ADDR,
            CallEncoder::<128>::new(selector("placeAsk(bytes32,uint64,uint64)"))
                .push_bytes32(&ev_id)
                .push_u64(5_400)
                .push_u64(5)
                .as_slice(),
        );
        assert_eq!(halted_place, Err(ERR_CIRCUIT_BREAKER_ACTIVE));

        let m106 = mock::transact_as(
            BOB_SELLER,
            BX_ADDR,
            CallEncoder::<64>::new(selector("matchMarket(bytes32)"))
                .push_bytes32(&ev_id)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(
            u64::from_be_bytes(m106[24..32].try_into().unwrap()),
            0,
            "matching frozen while Goal circuit breaker is active!"
        );
        assert_eq!(load_order(alice_oid).unwrap().status, STATUS_CANCELLED);
        assert_eq!(
            call_balance_of(&QUOTE_LEDGER, &ALICE_BUYER).unwrap(),
            alice_bal_before,
            "Alice receives 100% of her escrowed PUSD back on Goal circuit-breaker trip!"
        );

        // Verify `getMarketCircuitBreaker` reports `is_halted = 1` & `reason = CB_REASON_MATCH_GOAL (4)`!
        let cb_view = mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<64>::new(selector("getMarketCircuitBreaker(bytes32)"))
                .push_bytes32(&ev_id)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(cb_view[64], 1, "CB view is_halted must be 1 at block 106");
        assert_eq!(cb_view[67], 4, "CB view reason must be CB_REASON_MATCH_GOAL (4)");

        // Block 107 (cooldown expired): Circuit breaker automatically lifts; Carol's `keepInPlay=true`
        // Bid clears 10 lots against Bob!
        mock::set_block_number(107);
        mock::transact_as(
            BOB_SELLER,
            BX_ADDR,
            CallEncoder::<64>::new(selector("matchMarket(bytes32)"))
                .push_bytes32(&ev_id)
                .as_slice(),
        )
        .unwrap();

        assert_eq!(load_position(1, &ALICE_BUYER).long_lots, 0);
        assert_eq!(load_position(1, &CAROL_BUYER2).long_lots, 10);
        assert_eq!(load_position(1, &BOB_SELLER).short_lots, 10);

        // Block 110: Red Card dismissal (`shock_kind = 2` -> `CB_REASON_MATCH_RED_CARD = 5`) ALSO trips the Circuit Breaker,
        // while Bob's remaining 10-lot resting Ask CAN still be cancelled freely during the suspension!
        mock::set_block_number(110);
        mock::transact_as(
            ALICE_BUYER,
            MOCK_LWC_ADDR,
            CallEncoder::<128>::new(selector("setShockState(uint64,uint64,uint64)"))
                .push_u64(77)
                .push_u64(110)
                .push_u64(2 << 8) // Red Card (`shock_kind = 2`)
                .as_slice(),
        )
        .unwrap();
        let cb_red = mock::transact_as(
            ALICE_BUYER,
            BX_ADDR,
            CallEncoder::<64>::new(selector("getMarketCircuitBreaker(bytes32)"))
                .push_bytes32(&ev_id)
                .as_slice(),
        )
        .unwrap();
        assert_eq!(cb_red[64], 1);
        assert_eq!(cb_red[67], 5, "CB view reason must be CB_REASON_MATCH_RED_CARD (5)");
    }
}
