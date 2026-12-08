//! Self-Contained Codified IAS / IFRS Accounting Ledger **Haltproof Subroutine (HPS)** (`accounting-ledger`).
//!
//! Built on `hps_sdk::ifrs` for SuperLexicon's `code_hash`-deduplicated `WasmtimeAdapter`:
//! - **Zero Bytecode Duplication**: Uploaded once per subnet via `BYTECODE_STORE` and instantiated per
//!   company in 32 bytes (`code_hash`). All companies share one Cranelift-compiled `Arc<Module>` in
//!   validator RAM and execute 100% shard-parallel across companies with zero external rulebook subcalls.
//! - **Zero Creative Accounting**:
//!   1. No free-form `postManualJournal(Dr, Cr)` exists; every journal entry is derived exclusively
//!      through `hps_sdk::ifrs::BalancedBatch` (`sum(Dr) == sum(Cr)` enforced at the type level).
//!   2. **Virgin `treasuryIdentity` Exclusive Cash Custody**: `initialize(...)` directly invokes
//!      `treasuryIdentity.initializeWithNickname(self_address(), ...)` on an uninitialized `Identity`
//!      HFS (`KEY_INIT == 0`), proving zero prior owners or hidden delegates exist and making
//!      `AccountingLedger` the sole controller of outbound operating cash.
//!   3. **Inbound Cash Proof & `2900 Suspense` Quarantine**: Every `Dr 1010 Cash` verifies live
//!      `operatingBankLedger.balanceOf(treasuryIdentity) >= booked_cash + inflow`; unsolicited transfers
//!      into `treasuryIdentity` quarantine into `2900 Unattributed Cash Suspense` *(liability)*.
//!   4. **`HfsRegistry` Module `code_hash` Gate**: Sibling module hooks (`ProductLedger`, `ShareCapital`)
//!      must both hold Charter module authorization and match canonical `HfsRegistry` `code_hash`es.
//!   5. **Bilateral Counterparty Consent & `IAS 24` Anti-Wash-Sale Guard**: Credit invoices, leases, and
//!      term loans require counterparty `Identity` acceptance; related-party credit sales are banned and
//!      related-party cash flows are segregated into `4050 Related-Party Revenue` & `IAS 24` disclosures.
//!   6. **Live Read-Time Accrual Projection & Realized-Profit Dividend Gate**: `getFinancialStatements()`
//!      projects `IAS 16/38` depreciation, `IFRS 16` ROU amortization, `IFRS 15` deferred revenue, and
//!      `IFRS 9` aging `ECL` up to `context::block_number()` on every `eth_call`.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::governance::{
    query_charter_function_auth, require_active_charter, require_approved_hfs_code_hash,
    require_valid_identity, verify_and_consume_auth, ActionHasher, ACTION_CLOSE_FISCAL_PERIOD,
    ACTION_IFRS_DISBURSE, ACTION_SIGN_SERVICE_CONTRACT, CAP_EQUITY_SETTLEMENT, CAP_IFRS_RECORDER,
    CAP_MERCHANT_PAYMENT, ERR_AUTH_CONSUME_FAILED, ERR_CHARTER_MISMATCH, ERR_INVALID_PRODUCT_PARAMS,
    ERR_MISSING_ROLE, ERR_UNAUTHORIZED_MODULE, HFS_TYPE_PRODUCT_LEDGER, HFS_TYPE_SHARE_CAPITAL,
    POLICY_ACCOUNTING_OPS, POLICY_BOARD_RESOLUTION, ROLE_CHIEF_ACCOUNTANT, ROLE_PRODUCT_MANAGER,
    ROLE_TREASURY_MANAGER, ACTION_CONFIDENTIAL_BATCH, CAP_CONFIDENTIAL_LEDGER, HFS_TYPE_CONF_LEDGER,
    ACTION_LAUNCH_CROWDFUNDING, HFS_TYPE_CROWDFUNDING,
};
use hps_sdk::ifrs::{
    self, AccrualProjection, BalancedBatch, CashFlowClass, Side, ACC_ALLOWANCE_ECL, ACC_CASH,
    ACC_CASH_SUSPENSE, ACC_TAX_PAYABLE, ACC_TRADE_PAYABLES, ACC_ACCRUED_PAYROLL, COA_COUNT,
    ERR_IFRS_BANK_CASH_SHORTFALL, ERR_IFRS_CONF_PROOF_INVALID, ERR_IFRS_COUNTERPARTY_CONSENT_REQUIRED,
    ERR_IFRS_CUSTODY_OWNER_MISMATCH, ERR_IFRS_NOTHING_TO_POST, ERR_IFRS_SUBLEDGER_FULL,
    ERR_IFRS_SUBLEDGER_NOT_FOUND, ERR_IFRS_ZERO_OR_OVERFLOW, OPEX_GENERAL_ADMIN, OPEX_RND,
    OPEX_SALES_MARKETING,
};
use hps_sdk::keccak::keccak256;
use hps_sdk::ml::{dense_i8_relu, matmul_i8_acc32, matmul_q32};
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, selector, storage};

const EV_INITIALIZED: [u8; 32] =
    event_topic("IfrsLedgerInitialized(address,address,address,address)");
const EV_JOURNAL_POSTED: [u8; 32] =
    event_topic("IfrsJournalPosted(uint64,address,bytes32,bytes)");
const EV_SUBLEDGER_UPDATED: [u8; 32] =
    event_topic("IfrsSubledgerUpdated(uint64,bytes32,bytes)");
const EV_PERIOD_CLOSED: [u8; 32] =
    event_topic("IfrsFiscalPeriodClosed(uint64,int64,uint64,address)");
const EV_TREASURY_GUARD_CONFIGURED: [u8; 32] =
    event_topic("TreasuryGuardConfigured(uint64,uint64,address)");
const EV_TREASURY_CIRCUIT_LOCKED: [u8; 32] =
    event_topic("TreasuryCircuitLocked(address,uint64,uint64)");
const EV_TREASURY_CIRCUIT_UNLOCKED: [u8; 32] =
    event_topic("TreasuryCircuitUnlocked(address,uint64)");

pub const ERR_TREASURY_CIRCUIT_LOCKED: i32 = -78;
pub const ERR_INVALID_PASSKEY_STEPUP: i32 = -79;

const KEY_TREASURY_GUARD: &[u8] = b"ifrs:tguard";
const TREASURY_BURST_WINDOW_BLOCKS: u64 = 120;
const TREASURY_DAILY_WINDOW_BLOCKS: u64 = 20_000;
const TREASURY_ANOMALY_LOCK_BPS: u64 = 6_500;
const SEL_CFG_TGUARD: [u8; 4] = selector("configureTreasuryGuard(uint64,uint64,address)");

const SUBLEDGER_KIND_INV_SKU: u64 = 1;
const SUBLEDGER_KIND_FIXED_ASSET: u64 = 2;
const SUBLEDGER_KIND_LEASE: u64 = 3;
const SUBLEDGER_KIND_DEFERRED_REV: u64 = 4;
const SUBLEDGER_KIND_CREDIT_INVOICE: u64 = 5;
const SUBLEDGER_KIND_TERM_LOAN: u64 = 6;
const SUBLEDGER_KIND_AUX_COUNTERS: u64 = 7;
const SUBLEDGER_KIND_SERVICE_CONTRACT: u64 = 8;

const KEY_INIT: &[u8] = b"ifrs:init";
const KEY_REGISTRY: &[u8] = b"ifrs:reg";
const KEY_HFS_REGISTRY: &[u8] = b"ifrs:hfsreg";
const KEY_CHARTER: &[u8] = b"ifrs:chr";
const KEY_BANK_LEDGER: &[u8] = b"ifrs:bank";
const KEY_TREASURY_ID: &[u8] = b"ifrs:treas";
const KEY_CONF_LEDGER: &[u8] = b"ifrs:conf_led";
const KEY_INITIALIZER: &[u8] = b"ifrs:init_by";
const KEY_VIRGIN_CUSTODY: &[u8] = b"ifrs:virgin";

const KEY_COA_BLOB: &[u8] = b"ifrs:coa"; // 32 * 16B = 512B `(dr_u64_be, cr_u64_be)`
const KEY_FISCAL_PERIOD: &[u8] = b"ifrs:period";
const KEY_PERIOD_START_BLK: &[u8] = b"ifrs:pstart";
const KEY_LAST_CLOSED_BLK: &[u8] = b"ifrs:pclosed";
const KEY_JOURNAL_COUNT: &[u8] = b"ifrs:jcnt";

const KEY_CFO_NET: &[u8] = b"ifrs:cfo"; // i64 BE
const KEY_CFI_NET: &[u8] = b"ifrs:cfi"; // i64 BE
const KEY_CFF_NET: &[u8] = b"ifrs:cff"; // i64 BE
const KEY_CFO_IN: &[u8] = b"ifrs:cfo_in";
const KEY_CFO_OUT: &[u8] = b"ifrs:cfo_out";
const KEY_CFI_IN: &[u8] = b"ifrs:cfi_in";
const KEY_CFI_OUT: &[u8] = b"ifrs:cfi_out";
const KEY_CFF_IN: &[u8] = b"ifrs:cff_in";
const KEY_CFF_OUT: &[u8] = b"ifrs:cff_out";

const KEY_RP_TX_CNT: &[u8] = b"ifrs:rp_cnt";
const KEY_RP_INFLOW: &[u8] = b"ifrs:rp_in";
const KEY_RP_OUTFLOW: &[u8] = b"ifrs:rp_out";

const KEY_OPEX_RND: &[u8] = b"ifrs:op_rnd";
const KEY_OPEX_SM: &[u8] = b"ifrs:op_sm";
const KEY_OPEX_GA: &[u8] = b"ifrs:op_ga";

const KEY_TOTAL_UNITS_SOLD: &[u8] = b"ifrs:tot_units";
const KEY_SALE_COUNT: &[u8] = b"ifrs:sale_cnt";
const KEY_INV_SKU_COUNT: &[u8] = b"ifrs:inv_cnt";
const KEY_ASSET_COUNT: &[u8] = b"ifrs:ast_cnt";
const KEY_LEASE_COUNT: &[u8] = b"ifrs:lse_cnt";
const KEY_DEF_COUNT: &[u8] = b"ifrs:def_cnt";
const KEY_INVOICE_COUNT: &[u8] = b"ifrs:inv_ar_cnt";
const KEY_FIRST_OPEN_INVOICE: &[u8] = b"ifrs:ar_open0";
const KEY_LOAN_COUNT: &[u8] = b"ifrs:loan_cnt";
const KEY_SVC_COUNT: &[u8] = b"ifrs:svc_cnt";
const KEY_FIRST_ACTIVE_SVC: &[u8] = b"ifrs:svc_act0";

const MAX_INV_SKUS: u64 = 64;
const MAX_FIXED_ASSETS: u64 = 48;
const MAX_LEASES: u64 = 24;
const MAX_DEFERRED_CONTRACTS: u64 = 48;
const MAX_INVOICES: u64 = 10_000;
const MAX_PACKED_INVOICES: usize = 64;
const MAX_LOANS: u64 = 24;
const MAX_SERVICE_CONTRACTS: u64 = 2_048;
const MAX_PACKED_SERVICE_CONTRACTS: usize = 32;
const MAX_JOURNAL_SLICE: u64 = 24;

const JOURNAL_ENTRY_BYTES: usize = 140;
const SALE_RECORD_LEN: usize = 104;
const STATEMENTS_FRAME_BYTES: usize = 640;
const ANCHOR_HEADER_BYTES: usize = 272;

static mut SNAP_BUF: [u8; 24576] = [0u8; 24576];

const ROLE_CEO: [u8; 32] = keccak256(b"ROLE_CEO");
const ROLE_COO: [u8; 32] = keccak256(b"ROLE_COO");
const ROLE_CTO: [u8; 32] = keccak256(b"ROLE_CTO");

const SEL_PAY_OPEX: [u8; 4] =
    selector("payOperatingExpense(address,uint64,uint64,bool,bytes32,address)");
const SEL_PAY_PAYROLL: [u8; 4] =
    selector("bookPayrollRun(address,uint64,bool,bytes32,address)");
const SEL_SETTLE_PAYROLL: [u8; 4] =
    selector("settleAccruedPayroll(address,uint64,address)");
const SEL_SETTLE_AP: [u8; 4] = selector("settleTradePayable(address,uint64,address)");
const SEL_PROCURE_INV: [u8; 4] =
    selector("procureInventory(bytes32,address,uint64,uint64,bool,address)");
const SEL_WRITEDOWN_INV: [u8; 4] =
    selector("writeDownInventoryNrv(bytes32,uint64,address)");
const SEL_ACQUIRE_ASSET: [u8; 4] =
    selector("acquireCapitalAsset(address,uint64,uint64,uint64,uint64,bool,bytes32,address)");
const SEL_DISPOSE_ASSET: [u8; 4] =
    selector("disposeCapitalAsset(uint64,address,uint64,address)");
const SEL_OFFER_LEASE: [u8; 4] =
    selector("proposeLease(address,uint64,uint64,uint64,uint64,address)");
const SEL_PAY_LEASE: [u8; 4] = selector("payLeaseInstallment(uint64,address)");
const SEL_ISSUE_INVOICE: [u8; 4] =
    selector("issueCreditInvoice(address,bytes32,uint64,uint64,uint64,address)");
const SEL_OFFER_LOAN: [u8; 4] =
    selector("proposeTermLoan(address,uint64,uint64,address)");
const SEL_PAY_DEBT: [u8; 4] =
    selector("payDebtService(uint64,uint64,uint64,address)");
const SEL_ACCRUE_TAX: [u8; 4] = selector("accrueCurrentIncomeTax(uint64,address)");
const SEL_PAY_TAX: [u8; 4] = selector("payIncomeTax(address,uint64,address)");
const SEL_REFUND_SUSPENSE: [u8; 4] =
    selector("refundUnattributedDeposit(address,uint64,address)");
const SEL_PAY_DIVIDEND: [u8; 4] = selector("payDividend(address,uint64,address)");
const SEL_RECORD_PAID_IN_CAP: [u8; 4] =
    selector("recordPaidInCapital(uint64,uint64,uint64,address)");
const SEL_PROPOSE_SVC: [u8; 4] =
    selector("proposeServiceContract(address,bytes32,uint64,uint64,uint64,address)");
const SEL_CLOSE_PERIOD: [u8; 4] = selector("closeFiscalPeriod(address)");

hps_entry! {
    "hfsType()"                                                                         => handle_hfs_type,
    "standardsVersion()"                                                                => handle_standards_version,
    "initialize(address,address,address,address,address,string,string)"                 => handle_initialize,
    // Sibling module hooks (`ProductLedger` & `ShareCapital`, `HfsRegistry` `code_hash`-gated)
    "bookCashSale(bytes32,address,uint64,uint64,uint64)"                                => handle_book_cash_sale,
    "bookInventoryPurchaseFromModule(bytes32,address,uint64,uint64,bool)"               => handle_book_inv_from_module,
    "bookSalesReturnFromModule(bytes32,address,uint64,uint64)"                          => handle_book_return_from_module,
    "bookEquityIssuanceFromModule(address,uint64,uint64,uint64)"                        => handle_book_eq_from_module,
    "bookShareBuybackFromModule(address,uint64,uint64)"                                 => handle_book_buyback_from_module,
    "bookEsopVestingFromModule(address,uint64,uint64)"                                  => handle_book_esop_vest_from_module,
    "bookEsopExerciseFromModule(address,uint64,uint64,uint64,uint64)"                   => handle_book_esop_ex_from_module,
    // Governed Corporate Accounting & Atomic Treasury Disbursements
    "payOperatingExpense(address,uint64,uint64,bool,bytes32,address)"                   => handle_pay_operating_expense,
    "bookPayrollRun(address,uint64,bool,bytes32,address)"                               => handle_book_payroll_run,
    "settleAccruedPayroll(address,uint64,address)"                                      => handle_settle_accrued_payroll,
    "settleTradePayable(address,uint64,address)"                                        => handle_settle_trade_payable,
    "procureInventory(bytes32,address,uint64,uint64,bool,address)"                      => handle_procure_inventory,
    "writeDownInventoryNrv(bytes32,uint64,address)"                                     => handle_writedown_inventory_nrv,
    "acquireCapitalAsset(address,uint64,uint64,uint64,uint64,bool,bytes32,address)"     => handle_acquire_capital_asset,
    "disposeCapitalAsset(uint64,address,uint64,address)"                                => handle_dispose_capital_asset,
    "proposeLease(address,uint64,uint64,uint64,uint64,address)"                         => handle_propose_lease,
    "acceptAndCommenceLease(uint64)"                                                    => handle_accept_lease,
    "payLeaseInstallment(uint64,address)"                                               => handle_pay_lease_installment,
    "issueCreditInvoice(address,bytes32,uint64,uint64,uint64,address)"                  => handle_issue_credit_invoice,
    "acceptCreditInvoice(uint64)"                                                       => handle_accept_credit_invoice,
    "settleCreditInvoice(uint64,uint64)"                                                => handle_settle_credit_invoice,
    "proposeServiceContract(address,bytes32,uint64,uint64,uint64,address)"              => handle_propose_service_contract,
    "coSignServiceContract(uint64)"                                                     => handle_cosign_service_contract,
    "billServiceContractMonth(uint64)"                                                  => handle_bill_service_contract_month,
    "hashProposeServiceContract(address,bytes32,uint64,uint64,uint64)"                 => handle_hash_propose_service_contract,
    "purchaseSubscription(bytes32,uint64,uint64)"                                       => handle_purchase_subscription,
    "proposeTermLoan(address,uint64,uint64,address)"                                    => handle_propose_term_loan,
    "fundTermLoan(uint64)"                                                              => handle_fund_term_loan,
    "payDebtService(uint64,uint64,uint64,address)"                                      => handle_pay_debt_service,
    "accrueCurrentIncomeTax(uint64,address)"                                            => handle_accrue_income_tax,
    "payIncomeTax(address,uint64,address)"                                              => handle_pay_income_tax,
    "quarantineSuspenseCash()"                                                          => handle_quarantine_suspense_cash,
    "refundUnattributedDeposit(address,uint64,address)"                                 => handle_refund_suspense,
    "payDividend(address,uint64,address)"                                               => handle_pay_dividend,
    "recordPaidInCapital(uint64,uint64,uint64,address)"                                 => handle_record_paid_in_capital,
    "hashRecordPaidInCapital(uint64,uint64,uint64)"                                     => handle_hash_record_paid_in_capital,
    "processPeriodicAccruals()"                                                         => handle_process_periodic_accruals,
    "closeFiscalPeriod(address)"                                                        => handle_close_fiscal_period,
    // Action-Hash Helpers for Multi-Stage `Authorization` Quorums
    "hashCloseFiscalPeriod(uint64)"                                                     => handle_hash_close_fiscal_period,
    "hashPayDividend(address,uint64)"                                                   => handle_hash_pay_dividend,
    // Readers & Financial Statement Snapshots
    "getFinancialStatements()"                                                          => handle_get_financial_statements,
    "getRealtimeAnchorState()"                                                          => handle_get_realtime_anchor_state,
    "getSchedulesSnapshot()"                                                            => handle_get_schedules_snapshot,
    "getJournalSlice(uint64,uint64)"                                                    => handle_get_journal_slice,
    "journalCount()"                                                                    => handle_journal_count,
    "associatedCharter()"                                                               => handle_associated_charter,
    "associatedConstitution()"                                                          => handle_associated_charter,
    "identityRegistry()"                                                                => handle_identity_registry,
    "hfsRegistry()"                                                                     => handle_hfs_registry,
    "operatingBankLedger()"                                                             => handle_operating_bank_ledger,
    "treasuryIdentity()"                                                                => handle_treasury_identity,
    // Storefront Sub-Ledger Readers (compatible with `/commerce.html`)
    "totalRevenue()"                                                                    => handle_total_revenue,
    "totalUnitsSold()"                                                                  => handle_total_units_sold,
    "saleCount()"                                                                       => handle_sale_count,
    "getSale(uint64)"                                                                   => handle_get_sale,
    "productSalesOf(bytes32)"                                                           => handle_product_sales_of,
    "buyerPurchasesOf(address)"                                                         => handle_buyer_purchases_of,
    // Composable ConfidentialLedger (`HFS_TYPE_CONF_LEDGER`) Sibling Hooks
    "setConfidentialLedger(address,address)"                                            => handle_set_confidential_ledger,
    "confidentialLedger()"                                                              => handle_confidential_ledger,
    "bookConfidentialRollupFromModule(uint64,uint64,bool)"                              => handle_book_conf_rollup_from_module,
    "fundShieldedBatchFromModule(bytes32,uint64,bytes32,bytes,bytes)"                   => handle_fund_shielded_batch_from_module,
    "isVerifiedShieldedBatch(bytes32,address,uint64,bytes32)"                           => handle_is_verified_shielded_batch,
    // Board-Resolution-Activated Pre-Order Crowdfunding (`HFS_TYPE_CROWDFUNDING`) Hooks
    "activateCrowdfundingCampaign(address,address)"                                     => handle_activate_crowdfunding_campaign,
    "hashActivateCrowdfundingCampaign(address,bytes32)"                                 => handle_hash_activate_crowdfunding_campaign,
    "bookCrowdfundingProceedsFromCampaign(bytes32,uint64,uint64)"                       => handle_book_crowdfunding_proceeds,
    "bookCrowdfundingBudgetDisbursement(address,uint64,uint64,bytes32)"                 => handle_book_crowdfunding_budget_disbursement,
    "crowdfundingCampaignCount()"                                                       => handle_crowdfunding_campaign_count,
    "getCrowdfundingCampaign(uint64)"                                                   => handle_get_crowdfunding_campaign,
    "isRatifiedCrowdfundingCampaign(address)"                                           => handle_is_ratified_crowdfunding_campaign,
    // Anti-Salami-Slicing TinyML Treasury Guard + CFO Passkey 2FA + Q32.32 IFRS 9 Markov ECL
    "configureTreasuryGuard(uint64,uint64,address)"                                     => handle_configure_treasury_guard,
    "configureTreasuryGuardWithPasskey(address,uint64,uint64,uint64,bytes,bytes,bytes)" => handle_configure_treasury_guard_passkey,
    "unlockTreasuryWithPasskey(address,uint64,bytes,bytes,bytes)"                       => handle_unlock_treasury_with_passkey,
    "getTreasuryGuardState()"                                                           => handle_get_treasury_guard_state,
    "computeIfrs9MarkovEcl(uint64)"                                                     => handle_compute_ifrs9_markov_ecl,
}

// ============================================================================
// Storage Structs & Encoders
// ============================================================================

#[derive(Clone, Copy)]
struct InvSkuState {
    units_on_hand: u64,
    carrying_cost: u64,
    total_units_sold: u64,
}

#[derive(Clone, Copy)]
struct CapitalAssetRow {
    asset_class: u8,
    disposed: bool,
    cost: u64,
    residual: u64,
    useful_life_blocks: u64,
    acquired_block: u64,
    posted_depr: u64,
}

#[derive(Clone, Copy)]
struct LeaseRow {
    lessor: [u8; 20],
    status: u8, // 1 = proposed, 2 = active, 3 = completed
    initial_pv: u64,
    rem_liability: u64,
    periodic_payment: u64,
    rate_bps: u64,
    total_periods: u32,
    paid_periods: u32,
    period_blocks: u64,
    start_block: u64,
    posted_amort: u64,
}

#[derive(Clone, Copy)]
struct DeferredContractRow {
    customer: [u8; 20],
    is_related: bool,
    plan_tag: [u8; 8],
    total_amount: u64,
    posted_earned: u64,
    start_block: u64,
    duration_blocks: u64,
}

#[derive(Clone, Copy)]
struct CreditInvoiceRow {
    buyer: [u8; 20],
    product_id: [u8; 32],
    quantity: u64,
    status: u8, // 1 = offered (unbooked), 2 = open AR, 3 = paid
    original_amount: u64,
    open_amount: u64,
    issued_block: u64,
    due_block: u64,
}

#[derive(Clone, Copy)]
struct TermLoanRow {
    lender: [u8; 20],
    status: u8, // 1 = proposed, 2 = active, 3 = repaid
    initial_principal: u64,
    rem_principal: u64,
    rate_bps: u64,
    start_block: u64,
}

#[derive(Clone, Copy)]
struct ServiceContractRow {
    client: [u8; 20],
    status: u8, // 1 = Board-ratified (awaiting Client co-sign), 2 = Active, 3 = Completed
    monthly_amount: u64,
    total_months: u32,
    billed_months: u32,
    month_blocks: u64,
    start_block: u64,
    last_invoice_id: u64, // u64::MAX when no monthly invoice generated yet
    contract_tag: [u8; 24],
}

#[inline(never)]
fn put_bytes(buf: &mut [u8], off: usize, src: &[u8]) {
    let mut i = 0;
    while i < src.len() {
        buf[off + i] = src[i];
        i += 1;
    }
}

#[inline(never)]
fn put_u64(buf: &mut [u8], off: usize, val: u64) {
    put_bytes(buf, off, &val.to_be_bytes());
}

#[inline(never)]
fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    put_bytes(buf, off, &val.to_be_bytes());
}

#[inline(never)]
fn read_u64_be(buf: &[u8], off: usize) -> u64 {
    let mut x = [0u8; 8];
    let mut i = 0;
    while i < 8 {
        x[i] = buf[off + i];
        i += 1;
    }
    u64::from_be_bytes(x)
}

#[inline(never)]
fn read_u32_be(buf: &[u8], off: usize) -> u32 {
    let mut x = [0u8; 4];
    let mut i = 0;
    while i < 4 {
        x[i] = buf[off + i];
        i += 1;
    }
    u32::from_be_bytes(x)
}

#[inline(never)]
fn read_addr(buf: &[u8], off: usize) -> [u8; 20] {
    let mut a = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        a[i] = buf[off + i];
        i += 1;
    }
    a
}

fn addr_topic(addr: &[u8; 20]) -> [u8; 32] {
    let mut t = [0u8; 32];
    put_bytes(&mut t, 12, addr);
    t
}

fn u64_topic(val: u64) -> [u8; 32] {
    let mut t = [0u8; 32];
    put_u64(&mut t, 24, val);
    t
}

fn encode_inv_sku_wire(sku: &[u8; 32], st: &InvSkuState) -> [u8; 56] {
    let mut out = [0u8; 56];
    put_bytes(&mut out, 0, sku);
    put_u64(&mut out, 32, st.units_on_hand);
    put_u64(&mut out, 40, st.carrying_cost);
    put_u64(&mut out, 48, st.total_units_sold);
    out
}

fn encode_asset_wire(id: u64, row: &CapitalAssetRow, now: u64) -> [u8; 64] {
    let live_cum = if row.disposed {
        row.posted_depr
    } else {
        ifrs::compute_linear_depreciation(
            row.cost,
            row.residual,
            row.useful_life_blocks,
            row.acquired_block,
            now,
        )
    };
    let mut out = [0u8; 64];
    put_u64(&mut out, 0, id);
    out[8] = row.asset_class;
    out[9] = u8::from(row.disposed);
    put_u64(&mut out, 16, row.cost);
    put_u64(&mut out, 24, row.residual);
    put_u64(&mut out, 32, row.useful_life_blocks);
    put_u64(&mut out, 40, row.acquired_block);
    put_u64(&mut out, 48, row.posted_depr);
    put_u64(&mut out, 56, live_cum);
    out
}

fn encode_lease_wire(id: u64, ls: &LeaseRow) -> [u8; 96] {
    let mut out = [0u8; 96];
    put_u64(&mut out, 0, id);
    put_bytes(&mut out, 8, &ls.lessor);
    out[28] = ls.status;
    put_u64(&mut out, 32, ls.initial_pv);
    put_u64(&mut out, 40, ls.rem_liability);
    put_u64(&mut out, 48, ls.periodic_payment);
    put_u64(&mut out, 56, ls.rate_bps);
    put_u32(&mut out, 64, ls.total_periods);
    put_u32(&mut out, 68, ls.paid_periods);
    put_u64(&mut out, 72, ls.period_blocks);
    put_u64(&mut out, 80, ls.start_block);
    put_u64(&mut out, 88, ls.posted_amort);
    out
}

fn encode_def_wire(id: u64, dc: &DeferredContractRow, now: u64) -> [u8; 80] {
    let live_earned = ifrs::compute_linear_deferred_earned(
        dc.total_amount,
        dc.start_block,
        dc.duration_blocks,
        now,
    );
    let mut out = [0u8; 80];
    put_u64(&mut out, 0, id);
    put_bytes(&mut out, 8, &dc.customer);
    out[28] = u8::from(dc.is_related);
    put_u64(&mut out, 32, dc.total_amount);
    put_u64(&mut out, 40, dc.posted_earned);
    put_u64(&mut out, 48, live_earned);
    put_u64(&mut out, 56, dc.start_block);
    put_u64(&mut out, 64, dc.duration_blocks);
    put_bytes(&mut out, 72, &dc.plan_tag);
    out
}

fn encode_invoice_wire(id: u64, inv: &CreditInvoiceRow, now: u64) -> [u8; 72] {
    let live_ecl = if inv.status == 2 {
        ifrs::compute_invoice_ecl_amount(inv.open_amount, inv.due_block, now)
    } else {
        0
    };
    let mut out = [0u8; 72];
    put_u64(&mut out, 0, id);
    put_bytes(&mut out, 8, &inv.buyer);
    out[28] = inv.status;
    put_u64(&mut out, 32, inv.original_amount);
    put_u64(&mut out, 40, inv.open_amount);
    put_u64(&mut out, 48, live_ecl);
    put_u64(&mut out, 56, inv.issued_block);
    put_u64(&mut out, 64, inv.due_block);
    out
}

fn encode_loan_wire(id: u64, row: &TermLoanRow) -> [u8; 64] {
    let mut out = [0u8; 64];
    put_u64(&mut out, 0, id);
    put_bytes(&mut out, 8, &row.lender);
    out[28] = row.status;
    put_u64(&mut out, 32, row.initial_principal);
    put_u64(&mut out, 40, row.rem_principal);
    put_u64(&mut out, 48, row.rate_bps);
    put_u64(&mut out, 56, row.start_block);
    out
}

fn encode_svc_wire(id: u64, row: &ServiceContractRow) -> [u8; 96] {
    let mut out = [0u8; 96];
    put_u64(&mut out, 0, id);
    put_bytes(&mut out, 8, &row.client);
    out[28] = row.status;
    put_u64(&mut out, 32, row.monthly_amount);
    put_u32(&mut out, 40, row.total_months);
    put_u32(&mut out, 44, row.billed_months);
    put_u64(&mut out, 48, row.month_blocks);
    put_u64(&mut out, 56, row.start_block);
    put_u64(&mut out, 64, row.last_invoice_id);
    put_bytes(&mut out, 72, &row.contract_tag);
    out
}

fn encode_aux_counters_wire() -> [u8; 56] {
    let mut out = [0u8; 56];
    put_u64(&mut out, 0, storage::get_u64(KEY_RP_TX_CNT));
    put_u64(&mut out, 8, storage::get_u64(KEY_RP_INFLOW));
    put_u64(&mut out, 16, storage::get_u64(KEY_RP_OUTFLOW));
    put_u64(&mut out, 24, storage::get_u64(KEY_OPEX_RND));
    put_u64(&mut out, 32, storage::get_u64(KEY_OPEX_SM));
    put_u64(&mut out, 40, storage::get_u64(KEY_OPEX_GA));
    put_u64(&mut out, 48, storage::get_u64(KEY_SALE_COUNT));
    out
}

fn emit_aux_counters() {
    let wire = encode_aux_counters_wire();
    events::emit(
        &[
            EV_SUBLEDGER_UPDATED,
            u64_topic(SUBLEDGER_KIND_AUX_COUNTERS),
            u64_topic(storage::get_u64(KEY_JOURNAL_COUNT)),
        ],
        &wire,
    );
}

fn get_i64(key: &[u8]) -> i64 {
    let mut b = [0u8; 8];
    if storage::get_into(key, &mut b) == Some(8) {
        i64::from_be_bytes(b)
    } else {
        0
    }
}

fn set_i64(key: &[u8], val: i64) {
    storage::set(key, &val.to_be_bytes());
}

#[inline(never)]
fn load_coa_totals() -> [(u64, u64); COA_COUNT] {
    let mut out = [(0u64, 0u64); COA_COUNT];
    let mut raw = [0u8; COA_COUNT * 16];
    if storage::get_into(KEY_COA_BLOB, &mut raw) == Some(COA_COUNT * 16) {
        let mut i = 0;
        while i < COA_COUNT {
            let mut d = [0u8; 8];
            let mut c = [0u8; 8];
            d.copy_from_slice(&raw[i * 16..i * 16 + 8]);
            c.copy_from_slice(&raw[i * 16 + 8..i * 16 + 16]);
            out[i] = (u64::from_be_bytes(d), u64::from_be_bytes(c));
            i += 1;
        }
    }
    out
}

#[inline(never)]
fn save_coa_totals(totals: &[(u64, u64); COA_COUNT]) {
    let mut raw = [0u8; COA_COUNT * 16];
    let mut i = 0;
    while i < COA_COUNT {
        raw[i * 16..i * 16 + 8].copy_from_slice(&totals[i].0.to_be_bytes());
        raw[i * 16 + 8..i * 16 + 16].copy_from_slice(&totals[i].1.to_be_bytes());
        i += 1;
    }
    storage::set(KEY_COA_BLOB, &raw);
}

fn booked_cash_u64(totals: &[(u64, u64); COA_COUNT]) -> u64 {
    let (dr, cr) = totals[ACC_CASH as usize];
    dr.saturating_sub(cr)
}

fn bank_unit_scale(bank: &[u8; 20]) -> u64 {
    if *bank == [0u8; 20] {
        return 1;
    }
    let cd = CallEncoder::<16>::new(const { selector("decimals()") });
    let d = call::static_call_u64(bank, cd.as_slice()).unwrap_or(0);
    if d == 0 || d > 9 {
        1
    } else {
        10u64.pow(d as u32)
    }
}

fn query_bank_balance_of_treasury() -> Result<u64, i32> {
    let bank = storage::get_address(KEY_BANK_LEDGER).ok_or(-10)?;
    let treas = storage::get_address(KEY_TREASURY_ID).ok_or(-10)?;
    let cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") }).push_address(&treas);
    let raw = call::static_call_u64(&bank, cd.as_slice())?;
    Ok(raw / bank_unit_scale(&bank))
}

/// Enforce Inbound Cash Custody Proof: real bank balance in `treasuryIdentity` must cover
/// `booked_1010_cash + inflow_amount`.
fn require_inbound_bank_cash(totals: &[(u64, u64); COA_COUNT], inflow_amount: u64) -> Result<(), i32> {
    let actual = query_bank_balance_of_treasury()?;
    let expected = booked_cash_u64(totals)
        .checked_add(inflow_amount)
        .ok_or(ERR_IFRS_ZERO_OR_OVERFLOW)?;
    if actual < expected {
        return Err(ERR_IFRS_BANK_CASH_SHORTFALL);
    }
    Ok(())
}

/// Execute atomic outbound payment from `treasuryIdentity` (`owner() == AccountingLedger`).
fn disburse_treasury_cash(
    registry: &[u8; 20],
    totals: &[(u64, u64); COA_COUNT],
    payee_identity: &[u8; 20],
    amount: u64,
) -> Result<(), i32> {
    if amount == 0 {
        return Err(ERR_IFRS_ZERO_OR_OVERFLOW);
    }
    let treas = storage::get_address(KEY_TREASURY_ID).ok_or(-10)?;
    let bank = storage::get_address(KEY_BANK_LEDGER).ok_or(-10)?;
    if *payee_identity == [0u8; 20] || *payee_identity == treas {
        return Err(ERR_INVALID_PRODUCT_PARAMS);
    }
    require_valid_identity(registry, payee_identity)?;
    if booked_cash_u64(totals) < amount {
        return Err(ERR_IFRS_BANK_CASH_SHORTFALL);
    }
    let charter = storage::get_address(KEY_CHARTER).unwrap_or([0u8; 20]);
    record_or_reject_treasury_outflow(&charter, payee_identity, amount)?;

    let scaled_amt = amount
        .checked_mul(bank_unit_scale(&bank))
        .ok_or(ERR_IFRS_ZERO_OR_OVERFLOW)?;
    let cd = CallEncoder::<128>::new(const {
        selector("transferBankBalance(address,address,uint64)")
    })
    .push_address(&bank)
    .push_address(payee_identity)
    .push_u64(scaled_amt);
    let ok = call::call_bool(&treas, cd.as_slice())?;
    if !ok {
        return Err(ERR_IFRS_BANK_CASH_SHORTFALL);
    }
    Ok(())
}

/// Query `CorporateCharter` to detect if `party` is an `IAS 24` Related Party:
/// - `treasuryIdentity` or `corporateCharter` itself
/// - Active director (`isDirector(party)`)
/// - Key management personnel (`CEO`, `COO`, `CTO`, `TREASURY_MANAGER`, `CHIEF_ACCOUNTANT`, `PRODUCT_MANAGER`)
/// - Significant shareholder holding `>= 5%` of total converted common shares (`holder * 20 >= total`).
fn detect_related_party(charter: &[u8; 20], party: &[u8; 20]) -> bool {
    if *party == [0u8; 20] {
        return false;
    }
    let treas = storage::get_address(KEY_TREASURY_ID).unwrap_or([0u8; 20]);
    if *party == treas || *party == *charter {
        return true;
    }
    let dir_cd =
        CallEncoder::<64>::new(const { selector("isDirector(address)") }).push_address(party);
    if matches!(call::static_call_bool(charter, dir_cd.as_slice()), Ok(true)) {
        return true;
    }
    let kmp_roles = [
        ROLE_CEO,
        ROLE_COO,
        ROLE_CTO,
        ROLE_TREASURY_MANAGER,
        ROLE_CHIEF_ACCOUNTANT,
        ROLE_PRODUCT_MANAGER,
    ];
    let mut r = 0;
    while r < kmp_roles.len() {
        let r_cd = CallEncoder::<96>::new(const { selector("hasRole(bytes32,address)") })
            .push_bytes32(&kmp_roles[r])
            .push_address(party);
        if matches!(call::static_call_bool(charter, r_cd.as_slice()), Ok(true)) {
            return true;
        }
        r += 1;
    }
    let sh_cd = CallEncoder::<64>::new(const { selector("convertedCommonTotals(address)") })
        .push_address(party);
    if let Ok(raw) = call::static_call_raw(charter, sh_cd.as_slice()) {
        if raw.len() >= 64 {
            let mut hb = [0u8; 8];
            let mut tb = [0u8; 8];
            hb.copy_from_slice(&raw[24..32]);
            tb.copy_from_slice(&raw[56..64]);
            let holder = u64::from_be_bytes(hb);
            let total = u64::from_be_bytes(tb);
            if total > 0 && (holder as u128) * 20 >= (total as u128) {
                return true;
            }
        }
    }
    false
}

fn record_related_party_disclosure(is_inflow: bool, amount: u64) {
    if amount == 0 {
        return;
    }
    storage::set_u64(
        KEY_RP_TX_CNT,
        storage::get_u64(KEY_RP_TX_CNT).saturating_add(1),
    );
    if is_inflow {
        storage::set_u64(
            KEY_RP_INFLOW,
            storage::get_u64(KEY_RP_INFLOW).saturating_add(amount),
        );
    } else {
        storage::set_u64(
            KEY_RP_OUTFLOW,
            storage::get_u64(KEY_RP_OUTFLOW).saturating_add(amount),
        );
    }
    emit_aux_counters();
}

fn journal_key(idx: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"ifrs:j:").push_u64_be(idx)
}

/// Commit a verified `BalancedBatch` to the 32-account General Ledger, `IAS 7` Cash Flow totals,
/// and append-only General Journal tape, emitting a self-contained `IfrsJournalPosted` event log
/// carrying all double-entry lines and cash-flow deltas for realtime event-sourced statement UIs.
#[inline(never)]
fn commit_batch(
    totals: &mut [(u64, u64); COA_COUNT],
    batch: &BalancedBatch,
    counterparty: &[u8; 20],
    memo_tag: &[u8; 4],
) -> Result<u64, i32> {
    let lines = batch.lines();
    let mut i = 0;
    while i < lines.len() {
        let ln = lines[i];
        let (dr, cr) = totals[ln.account as usize];
        match ln.side {
            Side::Debit => {
                totals[ln.account as usize] = (
                    dr.checked_add(ln.amount).ok_or(ERR_IFRS_ZERO_OR_OVERFLOW)?,
                    cr,
                );
            }
            Side::Credit => {
                totals[ln.account as usize] = (
                    dr,
                    cr.checked_add(ln.amount).ok_or(ERR_IFRS_ZERO_OR_OVERFLOW)?,
                );
            }
        }
        i += 1;
    }
    save_coa_totals(totals);

    let delta = batch.cash_delta();
    if delta != 0 {
        let mag = delta.unsigned_abs();
        match batch.cash_flow_class() {
            CashFlowClass::Operating => {
                set_i64(KEY_CFO_NET, get_i64(KEY_CFO_NET).saturating_add(delta));
                if delta > 0 {
                    storage::set_u64(KEY_CFO_IN, storage::get_u64(KEY_CFO_IN).saturating_add(mag));
                } else {
                    storage::set_u64(KEY_CFO_OUT, storage::get_u64(KEY_CFO_OUT).saturating_add(mag));
                }
            }
            CashFlowClass::Investing => {
                set_i64(KEY_CFI_NET, get_i64(KEY_CFI_NET).saturating_add(delta));
                if delta > 0 {
                    storage::set_u64(KEY_CFI_IN, storage::get_u64(KEY_CFI_IN).saturating_add(mag));
                } else {
                    storage::set_u64(KEY_CFI_OUT, storage::get_u64(KEY_CFI_OUT).saturating_add(mag));
                }
            }
            CashFlowClass::Financing => {
                set_i64(KEY_CFF_NET, get_i64(KEY_CFF_NET).saturating_add(delta));
                if delta > 0 {
                    storage::set_u64(KEY_CFF_IN, storage::get_u64(KEY_CFF_IN).saturating_add(mag));
                } else {
                    storage::set_u64(KEY_CFF_OUT, storage::get_u64(KEY_CFF_OUT).saturating_add(mag));
                }
            }
            CashFlowClass::None => {}
        }
    }

    let j_idx = storage::get_u64(KEY_JOURNAL_COUNT);
    let entry_id = j_idx + 1;
    let blk = context::block_number();
    let period = storage::get_u64(KEY_FISCAL_PERIOD).max(1).min(255) as u8;
    let line_cnt = lines.len().min(ifrs::MAX_BATCH_LINES);

    let mut rec = [0u8; JOURNAL_ENTRY_BYTES];
    rec[0..8].copy_from_slice(&entry_id.to_be_bytes());
    rec[8..16].copy_from_slice(&blk.to_be_bytes());
    rec[16] = period;
    rec[17] = batch.standard_tag();
    rec[18] = batch.cash_flow_class() as u8;
    rec[19] = line_cnt as u8;
    rec[20..40].copy_from_slice(counterparty);
    rec[40..48].copy_from_slice(&batch.total_debit().to_be_bytes());
    rec[48..56].copy_from_slice(&delta.to_be_bytes());
    rec[56..60].copy_from_slice(memo_tag);
    let mut ev_lines = [0u8; ifrs::MAX_BATCH_LINES * 10];
    let mut l = 0;
    while l < line_cnt {
        let base = 60 + l * 10;
        let ebase = l * 10;
        rec[base] = lines[l].account;
        rec[base + 1] = lines[l].side as u8;
        rec[base + 2..base + 10].copy_from_slice(&lines[l].amount.to_be_bytes());
        ev_lines[ebase..ebase + 10].copy_from_slice(&rec[base..base + 10]);
        l += 1;
    }
    storage::set(journal_key(j_idx).as_slice(), &rec);
    storage::set_u64(KEY_JOURNAL_COUNT, entry_id);

    let mut meta_topic = [0u8; 32];
    meta_topic[0] = period;
    meta_topic[1] = batch.standard_tag();
    meta_topic[2] = batch.cash_flow_class() as u8;
    meta_topic[3] = line_cnt as u8;
    meta_topic[4..8].copy_from_slice(memo_tag);
    meta_topic[8..16].copy_from_slice(&blk.to_be_bytes());
    meta_topic[16..24].copy_from_slice(&batch.total_debit().to_be_bytes());
    meta_topic[24..32].copy_from_slice(&delta.to_be_bytes());

    events::emit(
        &[
            EV_JOURNAL_POSTED,
            u64_topic(entry_id),
            addr_topic(counterparty),
            meta_topic,
        ],
        &ev_lines[..line_cnt * 10],
    );

    Ok(entry_id)
}

// ============================================================================
// Sub-Ledger Storage Helpers
// ============================================================================

fn inv_idx_key(i: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"inv:i:").push_u64_be(i)
}
fn inv_sku_key(sku: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"inv:s:").push(sku)
}

fn load_inv_sku(sku: &[u8; 32]) -> Option<InvSkuState> {
    let mut b = [0u8; 24];
    if storage::get_into(inv_sku_key(sku).as_slice(), &mut b) != Some(24) {
        return None;
    }
    Some(InvSkuState {
        units_on_hand: read_u64_be(&b, 0),
        carrying_cost: read_u64_be(&b, 8),
        total_units_sold: read_u64_be(&b, 16),
    })
}

fn save_inv_sku(sku: &[u8; 32], st: &InvSkuState) -> Result<(), i32> {
    let k = inv_sku_key(sku);
    if !storage::exists(k.as_slice()) {
        let cnt = storage::get_u64(KEY_INV_SKU_COUNT);
        if cnt >= MAX_INV_SKUS {
            return Err(ERR_IFRS_SUBLEDGER_FULL);
        }
        storage::set(inv_idx_key(cnt).as_slice(), sku);
        storage::set_u64(KEY_INV_SKU_COUNT, cnt + 1);
    }
    let mut b = [0u8; 24];
    put_u64(&mut b, 0, st.units_on_hand);
    put_u64(&mut b, 8, st.carrying_cost);
    put_u64(&mut b, 16, st.total_units_sold);
    storage::set(k.as_slice(), &b);
    let wire = encode_inv_sku_wire(sku, st);
    events::emit(
        &[EV_SUBLEDGER_UPDATED, u64_topic(SUBLEDGER_KIND_INV_SKU), *sku],
        &wire,
    );
    Ok(())
}

fn asset_key(id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"ast:").push_u64_be(id)
}
fn save_asset(id: u64, row: &CapitalAssetRow) {
    let mut b = [0u8; 42];
    b[0] = row.asset_class;
    b[1] = u8::from(row.disposed);
    put_u64(&mut b, 2, row.cost);
    put_u64(&mut b, 10, row.residual);
    put_u64(&mut b, 18, row.useful_life_blocks);
    put_u64(&mut b, 26, row.acquired_block);
    put_u64(&mut b, 34, row.posted_depr);
    storage::set(asset_key(id).as_slice(), &b);
    let wire = encode_asset_wire(id, row, context::block_number());
    events::emit(
        &[
            EV_SUBLEDGER_UPDATED,
            u64_topic(SUBLEDGER_KIND_FIXED_ASSET),
            u64_topic(id),
        ],
        &wire,
    );
}
fn load_asset(id: u64) -> Option<CapitalAssetRow> {
    let mut b = [0u8; 42];
    if storage::get_into(asset_key(id).as_slice(), &mut b) != Some(42) {
        return None;
    }
    Some(CapitalAssetRow {
        asset_class: b[0],
        disposed: b[1] == 1,
        cost: read_u64_be(&b, 2),
        residual: read_u64_be(&b, 10),
        useful_life_blocks: read_u64_be(&b, 18),
        acquired_block: read_u64_be(&b, 26),
        posted_depr: read_u64_be(&b, 34),
    })
}

fn lease_key(id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"lse:").push_u64_be(id)
}
fn save_lease(id: u64, row: &LeaseRow) {
    let mut b = [0u8; 85];
    put_bytes(&mut b, 0, &row.lessor);
    b[20] = row.status;
    put_u64(&mut b, 21, row.initial_pv);
    put_u64(&mut b, 29, row.rem_liability);
    put_u64(&mut b, 37, row.periodic_payment);
    put_u64(&mut b, 45, row.rate_bps);
    put_u32(&mut b, 53, row.total_periods);
    put_u32(&mut b, 57, row.paid_periods);
    put_u64(&mut b, 61, row.period_blocks);
    put_u64(&mut b, 69, row.start_block);
    put_u64(&mut b, 77, row.posted_amort);
    storage::set(lease_key(id).as_slice(), &b);
    let wire = encode_lease_wire(id, row);
    events::emit(
        &[
            EV_SUBLEDGER_UPDATED,
            u64_topic(SUBLEDGER_KIND_LEASE),
            u64_topic(id),
        ],
        &wire,
    );
}
fn load_lease(id: u64) -> Option<LeaseRow> {
    let mut b = [0u8; 85];
    if storage::get_into(lease_key(id).as_slice(), &mut b) != Some(85) {
        return None;
    }
    Some(LeaseRow {
        lessor: read_addr(&b, 0),
        status: b[20],
        initial_pv: read_u64_be(&b, 21),
        rem_liability: read_u64_be(&b, 29),
        periodic_payment: read_u64_be(&b, 37),
        rate_bps: read_u64_be(&b, 45),
        total_periods: read_u32_be(&b, 53),
        paid_periods: read_u32_be(&b, 57),
        period_blocks: read_u64_be(&b, 61),
        start_block: read_u64_be(&b, 69),
        posted_amort: read_u64_be(&b, 77),
    })
}

fn def_key(id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"def:").push_u64_be(id)
}
fn save_def(id: u64, row: &DeferredContractRow) {
    let mut b = [0u8; 61];
    put_bytes(&mut b, 0, &row.customer);
    b[20] = u8::from(row.is_related);
    put_bytes(&mut b, 21, &row.plan_tag);
    put_u64(&mut b, 29, row.total_amount);
    put_u64(&mut b, 37, row.posted_earned);
    put_u64(&mut b, 45, row.start_block);
    put_u64(&mut b, 53, row.duration_blocks);
    storage::set(def_key(id).as_slice(), &b);
    let wire = encode_def_wire(id, row, context::block_number());
    events::emit(
        &[
            EV_SUBLEDGER_UPDATED,
            u64_topic(SUBLEDGER_KIND_DEFERRED_REV),
            u64_topic(id),
        ],
        &wire,
    );
}
fn load_def(id: u64) -> Option<DeferredContractRow> {
    let mut b = [0u8; 61];
    if storage::get_into(def_key(id).as_slice(), &mut b) != Some(61) {
        return None;
    }
    let mut plan_tag = [0u8; 8];
    put_bytes(&mut plan_tag, 0, &b[21..29]);
    Some(DeferredContractRow {
        customer: read_addr(&b, 0),
        is_related: b[20] == 1,
        plan_tag,
        total_amount: read_u64_be(&b, 29),
        posted_earned: read_u64_be(&b, 37),
        start_block: read_u64_be(&b, 45),
        duration_blocks: read_u64_be(&b, 53),
    })
}

fn invoice_key(id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"ar:").push_u64_be(id)
}
fn save_invoice(id: u64, row: &CreditInvoiceRow) {
    let mut b = [0u8; 93];
    put_bytes(&mut b, 0, &row.buyer);
    put_bytes(&mut b, 20, &row.product_id);
    put_u64(&mut b, 52, row.quantity);
    b[60] = row.status;
    put_u64(&mut b, 61, row.original_amount);
    put_u64(&mut b, 69, row.open_amount);
    put_u64(&mut b, 77, row.issued_block);
    put_u64(&mut b, 85, row.due_block);
    storage::set(invoice_key(id).as_slice(), &b);
    let wire = encode_invoice_wire(id, row, context::block_number());
    events::emit(
        &[
            EV_SUBLEDGER_UPDATED,
            u64_topic(SUBLEDGER_KIND_CREDIT_INVOICE),
            u64_topic(id),
        ],
        &wire,
    );
}
fn load_invoice(id: u64) -> Option<CreditInvoiceRow> {
    let mut b = [0u8; 93];
    if storage::get_into(invoice_key(id).as_slice(), &mut b) != Some(93) {
        return None;
    }
    let mut product_id = [0u8; 32];
    put_bytes(&mut product_id, 0, &b[20..52]);
    Some(CreditInvoiceRow {
        buyer: read_addr(&b, 0),
        product_id,
        quantity: read_u64_be(&b, 52),
        status: b[60],
        original_amount: read_u64_be(&b, 61),
        open_amount: read_u64_be(&b, 69),
        issued_block: read_u64_be(&b, 77),
        due_block: read_u64_be(&b, 85),
    })
}

fn loan_key(id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"ln:").push_u64_be(id)
}
fn save_loan(id: u64, row: &TermLoanRow) {
    let mut b = [0u8; 53];
    put_bytes(&mut b, 0, &row.lender);
    b[20] = row.status;
    put_u64(&mut b, 21, row.initial_principal);
    put_u64(&mut b, 29, row.rem_principal);
    put_u64(&mut b, 37, row.rate_bps);
    put_u64(&mut b, 45, row.start_block);
    storage::set(loan_key(id).as_slice(), &b);
    let wire = encode_loan_wire(id, row);
    events::emit(
        &[
            EV_SUBLEDGER_UPDATED,
            u64_topic(SUBLEDGER_KIND_TERM_LOAN),
            u64_topic(id),
        ],
        &wire,
    );
}
fn load_loan(id: u64) -> Option<TermLoanRow> {
    let mut b = [0u8; 53];
    if storage::get_into(loan_key(id).as_slice(), &mut b) != Some(53) {
        return None;
    }
    Some(TermLoanRow {
        lender: read_addr(&b, 0),
        status: b[20],
        initial_principal: read_u64_be(&b, 21),
        rem_principal: read_u64_be(&b, 29),
        rate_bps: read_u64_be(&b, 37),
        start_block: read_u64_be(&b, 45),
    })
}

fn svc_key(id: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"svc:").push_u64_be(id)
}
fn save_svc(id: u64, row: &ServiceContractRow) {
    let mut b = [0u8; 85];
    put_bytes(&mut b, 0, &row.client);
    b[20] = row.status;
    put_u64(&mut b, 21, row.monthly_amount);
    put_u32(&mut b, 29, row.total_months);
    put_u32(&mut b, 33, row.billed_months);
    put_u64(&mut b, 37, row.month_blocks);
    put_u64(&mut b, 45, row.start_block);
    put_u64(&mut b, 53, row.last_invoice_id);
    put_bytes(&mut b, 61, &row.contract_tag);
    storage::set(svc_key(id).as_slice(), &b);
    let wire = encode_svc_wire(id, row);
    events::emit(
        &[
            EV_SUBLEDGER_UPDATED,
            u64_topic(SUBLEDGER_KIND_SERVICE_CONTRACT),
            u64_topic(id),
        ],
        &wire,
    );
}
fn load_svc(id: u64) -> Option<ServiceContractRow> {
    let mut b = [0u8; 85];
    if storage::get_into(svc_key(id).as_slice(), &mut b) != Some(85) {
        return None;
    }
    let mut contract_tag = [0u8; 24];
    put_bytes(&mut contract_tag, 0, &b[61..85]);
    Some(ServiceContractRow {
        client: read_addr(&b, 0),
        status: b[20],
        monthly_amount: read_u64_be(&b, 21),
        total_months: read_u32_be(&b, 29),
        billed_months: read_u32_be(&b, 33),
        month_blocks: read_u64_be(&b, 37),
        start_block: read_u64_be(&b, 45),
        last_invoice_id: read_u64_be(&b, 53),
        contract_tag,
    })
}

fn advance_first_open_invoice() {
    let total = storage::get_u64(KEY_INVOICE_COUNT);
    let mut cur = storage::get_u64(KEY_FIRST_OPEN_INVOICE);
    let start = cur;
    while cur < total {
        if let Some(inv) = load_invoice(cur) {
            if inv.status == 3 {
                cur += 1;
                continue;
            }
        }
        break;
    }
    if cur > start {
        storage::set_u64(KEY_FIRST_OPEN_INVOICE, cur);
    }
}

fn advance_first_active_svc() {
    let total = storage::get_u64(KEY_SVC_COUNT);
    let mut cur = storage::get_u64(KEY_FIRST_ACTIVE_SVC);
    let start = cur;
    while cur < total {
        if let Some(row) = load_svc(cur) {
            if row.status == 3 {
                cur += 1;
                continue;
            }
        }
        break;
    }
    if cur > start {
        storage::set_u64(KEY_FIRST_ACTIVE_SVC, cur);
    }
}

fn sale_key(sale_idx: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"sale:").push_u64_be(sale_idx)
}
fn product_stats_key(product_id: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"ps:").push(product_id)
}
fn buyer_stats_key(buyer: &[u8; 20]) -> KeyBuilder<32> {
    KeyBuilder::<32>::new().push(b"bs:").push(buyer)
}
fn load_pair_u64(key: &[u8]) -> (u64, u64) {
    let mut buf = [0u8; 16];
    if storage::get_into(key, &mut buf) != Some(16) {
        return (0, 0);
    }
    let mut a = [0u8; 8];
    let mut b = [0u8; 8];
    a.copy_from_slice(&buf[0..8]);
    b.copy_from_slice(&buf[8..16]);
    (u64::from_be_bytes(a), u64::from_be_bytes(b))
}
fn store_pair_u64(key: &[u8], first: u64, second: u64) {
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&first.to_be_bytes());
    buf[8..16].copy_from_slice(&second.to_be_bytes());
    storage::set(key, &buf);
}

fn append_sku_sale_subledger(
    product_id: &[u8; 32],
    buyer: &[u8; 20],
    quantity: u64,
    unit_price: u64,
    total_amount: u64,
    recorder_addr: &[u8; 20],
) -> u64 {
    let sale_idx = storage::get_u64(KEY_SALE_COUNT);
    let blk = context::block_number();
    let mut raw = [0u8; SALE_RECORD_LEN];
    raw[0..32].copy_from_slice(product_id);
    raw[32..52].copy_from_slice(buyer);
    raw[52..60].copy_from_slice(&quantity.to_be_bytes());
    raw[60..68].copy_from_slice(&unit_price.to_be_bytes());
    raw[68..76].copy_from_slice(&total_amount.to_be_bytes());
    raw[76..84].copy_from_slice(&blk.to_be_bytes());
    raw[84..104].copy_from_slice(recorder_addr);
    storage::set(sale_key(sale_idx).as_slice(), &raw);
    storage::set_u64(KEY_SALE_COUNT, sale_idx + 1);
    storage::set_u64(
        KEY_TOTAL_UNITS_SOLD,
        storage::get_u64(KEY_TOTAL_UNITS_SOLD).saturating_add(quantity),
    );

    let pk = product_stats_key(product_id);
    let (pu, pr) = load_pair_u64(pk.as_slice());
    store_pair_u64(
        pk.as_slice(),
        pu.saturating_add(quantity),
        pr.saturating_add(total_amount),
    );

    let bk = buyer_stats_key(buyer);
    let (bu, bs) = load_pair_u64(bk.as_slice());
    store_pair_u64(
        bk.as_slice(),
        bu.saturating_add(quantity),
        bs.saturating_add(total_amount),
    );
    emit_aux_counters();
    sale_idx
}

// ============================================================================
// Governance & Sibling-Module Authorization Helpers
// ============================================================================

fn ensure_active() -> Result<([u8; 20], [u8; 20]), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let registry = storage::get_address(KEY_REGISTRY).ok_or(-10)?;
    let charter = storage::get_address(KEY_CHARTER).ok_or(-10)?;
    require_active_charter(&charter)?;
    Ok((registry, charter))
}

fn require_verified_sibling_module(expected_hfs_type: &[u8; 32], extra_cap: &[u8; 32]) -> Result<([u8; 20], [u8; 20], [u8; 20]), i32> {
    let (registry, charter) = ensure_active()?;
    let caller = context::msg_sender();
    let has_cap = {
        let c1 = CallEncoder::<96>::new(const {
            selector("isAuthorizedModule(address,bytes32)")
        })
        .push_address(&caller)
        .push_bytes32(&CAP_IFRS_RECORDER);
        let c2 = CallEncoder::<96>::new(const {
            selector("isAuthorizedModule(address,bytes32)")
        })
        .push_address(&caller)
        .push_bytes32(extra_cap);
        matches!(call::static_call_bool(&charter, c1.as_slice()), Ok(true))
            || matches!(call::static_call_bool(&charter, c2.as_slice()), Ok(true))
    };
    if !has_cap {
        return Err(ERR_UNAUTHORIZED_MODULE);
    }
    let hfs_reg = storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]);
    if hfs_reg != [0u8; 20] {
        require_approved_hfs_code_hash(&hfs_reg, expected_hfs_type, &caller)?;
    }
    Ok((registry, charter, caller))
}

/// Governance check for routine corporate accounting & treasury operations:
/// - Consumes `auth_obj` when provided (required whenever `CorporateCharter.setFunctionAuth` set a
///   custom multi-stage policy).
/// - When `auth_obj == 0x0` and no custom multi-stage policy override is set, permits direct
///   execution by an active `ROLE_CHIEF_ACCOUNTANT`, `ROLE_TREASURY_MANAGER`, or sole director (`directorCount() == 1`).
#[inline(never)]
fn require_accounting_ops_auth(
    fn_selector: &[u8; 4],
    action_hash: &[u8; 32],
    auth_obj: &[u8; 20],
) -> Result<([u8; 20], [u8; 20], [u8; 20]), i32> {
    let (registry, charter) = ensure_active()?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let me = context::self_address();
    let explicit_pol = query_charter_function_auth(&charter, &me, fn_selector);

    if *auth_obj != [0u8; 20] {
        let req_pol = if let Some(pol) = explicit_pol {
            pol
        } else {
            let pid_cd = CallEncoder::<16>::new(const { selector("policyId()") });
            if let Ok(raw_pid) = call::static_call_raw(auth_obj, pid_cd.as_slice()) {
                if raw_pid.len() >= 32 {
                    let mut p = [0u8; 32];
                    p.copy_from_slice(&raw_pid[..32]);
                    p
                } else {
                    POLICY_BOARD_RESOLUTION
                }
            } else {
                POLICY_BOARD_RESOLUTION
            }
        };
        verify_and_consume_auth(&registry, auth_obj, &charter, &req_pol, action_hash, &caller)?;
        return Ok((registry, charter, caller));
    }

    if let Some(pol) = explicit_pol {
        if pol != POLICY_ACCOUNTING_OPS
            && pol != ROLE_CHIEF_ACCOUNTANT
            && pol != ROLE_TREASURY_MANAGER
        {
            return Err(ERR_AUTH_CONSUME_FAILED);
        }
    }

    let check_role = |role_id: &[u8; 32]| -> bool {
        let cd = CallEncoder::<96>::new(const { selector("hasRole(bytes32,address)") })
            .push_bytes32(role_id)
            .push_address(&caller);
        matches!(call::static_call_bool(&charter, cd.as_slice()), Ok(true))
    };

    if check_role(&ROLE_CHIEF_ACCOUNTANT) || check_role(&ROLE_TREASURY_MANAGER) {
        return Ok((registry, charter, caller));
    }

    let dcnt_cd = CallEncoder::<16>::new(const { selector("directorCount()") });
    let dcnt = call::static_call_u64(&charter, dcnt_cd.as_slice()).unwrap_or(0);
    let is_dir_cd =
        CallEncoder::<64>::new(const { selector("isDirector(address)") }).push_address(&caller);
    if dcnt == 1 && matches!(call::static_call_bool(&charter, is_dir_cd.as_slice()), Ok(true)) {
        return Ok((registry, charter, caller));
    }

    Err(ERR_MISSING_ROLE)
}

/// Governance check for Board-level capital & period-close actions (`payDividend`, `closeFiscalPeriod`).
#[inline(never)]
fn require_board_level_auth(
    fn_selector: &[u8; 4],
    action_hash: &[u8; 32],
    auth_obj: &[u8; 20],
) -> Result<([u8; 20], [u8; 20], [u8; 20]), i32> {
    let (registry, charter) = ensure_active()?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let me = context::self_address();
    let explicit_pol = query_charter_function_auth(&charter, &me, fn_selector);
    if *auth_obj != [0u8; 20] {
        let req_pol = explicit_pol.unwrap_or(POLICY_BOARD_RESOLUTION);
        verify_and_consume_auth(&registry, auth_obj, &charter, &req_pol, action_hash, &caller)?;
        return Ok((registry, charter, caller));
    }
    if explicit_pol.is_some() {
        return Err(ERR_AUTH_CONSUME_FAILED);
    }
    let dcnt_cd = CallEncoder::<16>::new(const { selector("directorCount()") });
    let dcnt = call::static_call_u64(&charter, dcnt_cd.as_slice()).unwrap_or(0);
    let is_dir_cd =
        CallEncoder::<64>::new(const { selector("isDirector(address)") }).push_address(&caller);
    if dcnt == 1 && matches!(call::static_call_bool(&charter, is_dir_cd.as_slice()), Ok(true)) {
        return Ok((registry, charter, caller));
    }
    Err(ERR_AUTH_CONSUME_FAILED)
}

fn disburse_action_hash(tag: u8, party: &[u8; 20], amount: u64, extra: u64) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &ACTION_IFRS_DISBURSE)
        .push_u64(tag as u64)
        .push_address(party)
        .push_u64(amount)
        .push_u64(extra)
        .finish()
}

// ============================================================================
// Live Accrual Projection & Periodic Accrual Sweep
// ============================================================================

fn compute_live_accrual_projection(totals: &[(u64, u64); COA_COUNT], now_block: u64) -> AccrualProjection {
    let mut proj = AccrualProjection::default();

    // 1. IAS 16 PPE & IAS 38 Intangible straight-line depreciation/amortization
    let ast_cnt = storage::get_u64(KEY_ASSET_COUNT);
    let mut i = 0u64;
    while i < ast_cnt {
        if let Some(a) = load_asset(i) {
            if !a.disposed {
                let cum = ifrs::compute_linear_depreciation(
                    a.cost,
                    a.residual,
                    a.useful_life_blocks,
                    a.acquired_block,
                    now_block,
                );
                let delta = cum.saturating_sub(a.posted_depr);
                if a.asset_class == ifrs::ASSET_CLASS_FINITE_INTANGIBLE {
                    proj.unposted_intang_amort = proj.unposted_intang_amort.saturating_add(delta);
                } else {
                    proj.unposted_ppe_depr = proj.unposted_ppe_depr.saturating_add(delta);
                }
            }
        }
        i += 1;
    }

    // 2. IFRS 16 ROU Lease straight-line amortization
    let lse_cnt = storage::get_u64(KEY_LEASE_COUNT);
    let mut l = 0u64;
    while l < lse_cnt {
        if let Some(ls) = load_lease(l) {
            if ls.status == 2 {
                let total_blks = (ls.total_periods as u64).saturating_mul(ls.period_blocks);
                let cum = ifrs::compute_linear_depreciation(
                    ls.initial_pv,
                    0,
                    total_blks,
                    ls.start_block,
                    now_block,
                );
                proj.unposted_rou_amort = proj
                    .unposted_rou_amort
                    .saturating_add(cum.saturating_sub(ls.posted_amort));
            }
        }
        l += 1;
    }

    // 3. IFRS 15 Over-Time Deferred Contract revenue
    let def_cnt = storage::get_u64(KEY_DEF_COUNT);
    let mut d = 0u64;
    while d < def_cnt {
        if let Some(dc) = load_def(d) {
            let cum = ifrs::compute_linear_deferred_earned(
                dc.total_amount,
                dc.start_block,
                dc.duration_blocks,
                now_block,
            );
            let delta = cum.saturating_sub(dc.posted_earned);
            if dc.is_related {
                proj.unposted_deferred_rev_related =
                    proj.unposted_deferred_rev_related.saturating_add(delta);
            } else {
                proj.unposted_deferred_rev_arms =
                    proj.unposted_deferred_rev_arms.saturating_add(delta);
            }
        }
        d += 1;
    }

    // 4. IFRS 9 Deterministic Aging ECL across open Trade Receivable invoices
    let inv_cnt = storage::get_u64(KEY_INVOICE_COUNT);
    let mut target_ecl = 0u64;
    let mut ar = storage::get_u64(KEY_FIRST_OPEN_INVOICE);
    while ar < inv_cnt {
        if let Some(inv) = load_invoice(ar) {
            if inv.status == 2 && inv.open_amount > 0 {
                target_ecl = target_ecl.saturating_add(ifrs::compute_invoice_ecl_amount(
                    inv.open_amount,
                    inv.due_block,
                    now_block,
                ));
            }
        }
        ar += 1;
    }
    proj.target_ecl_allowance = target_ecl;

    // 5. IAS 7 Bank Cash vs Booked 1010 Cash reconciliation
    if let Ok(actual_bank) = query_bank_balance_of_treasury() {
        let booked = booked_cash_u64(totals);
        if actual_bank > booked {
            proj.unattributed_bank_inflow = actual_bank - booked;
        } else if actual_bank < booked {
            proj.bank_custody_shortfall = booked - actual_bank;
        }
    }

    proj
}

/// Bill one due monthly installment for active `ServiceContractRow` `svc_id`, creating an open `IFRS 9`
/// `CreditInvoiceRow` (`1100 Current Trade Receivables`) and reclassifying from `1800 Future Contract Receivables`.
fn bill_single_svc_installment(
    totals: &mut [(u64, u64); COA_COUNT],
    svc_id: u64,
    row: &mut ServiceContractRow,
    now_block: u64,
) -> Result<u64, i32> {
    if row.status != 2 || row.billed_months >= row.total_months {
        return Err(ERR_IFRS_NOTHING_TO_POST);
    }
    let next_month_num = (row.billed_months as u64) + 1;
    let due_at = row
        .start_block
        .saturating_add(next_month_num.saturating_mul(row.month_blocks));
    if now_block < due_at {
        return Err(ERR_IFRS_NOTHING_TO_POST);
    }
    let inv_id = storage::get_u64(KEY_INVOICE_COUNT);
    if inv_id >= MAX_INVOICES {
        return Err(ERR_IFRS_SUBLEDGER_FULL);
    }

    let batch = ifrs::derive_service_contract_billing(row.monthly_amount)?;
    let mut prod_tag = [0u8; 32];
    prod_tag[0..24].copy_from_slice(&row.contract_tag);
    save_invoice(
        inv_id,
        &CreditInvoiceRow {
            buyer: row.client,
            product_id: prod_tag,
            quantity: next_month_num,
            status: 2, // Open Current Receivable (`1100`) — contract already bilaterally co-signed!
            original_amount: row.monthly_amount,
            open_amount: row.monthly_amount,
            issued_block: now_block,
            due_block: now_block.saturating_add(row.month_blocks),
        },
    );
    storage::set_u64(KEY_INVOICE_COUNT, inv_id + 1);

    row.billed_months += 1;
    row.last_invoice_id = inv_id;
    if row.billed_months >= row.total_months {
        row.status = 3;
    }
    save_svc(svc_id, row);
    if row.status == 3 {
        advance_first_active_svc();
    }

    let _ = commit_batch(totals, &batch, &row.client, b"SVCB")?;
    Ok(inv_id)
}

/// Post all currently due periodic accruals (`IAS 16/38`, `IFRS 16`, `IFRS 15`, `IFRS 9`, and
/// `2900 Unattributed Cash Suspense` quarantine) into permanent storage. Returns number of batches posted.
#[inline(never)]
fn sweep_periodic_accruals_internal(totals: &mut [(u64, u64); COA_COUNT]) -> Result<u64, i32> {
    let now_block = context::block_number();
    let mut posted_batches = 0u64;
    let me = context::self_address();

    // 1. Depreciation & Amortization
    let mut ppe_delta = 0u64;
    let mut intang_delta = 0u64;
    let ast_cnt = storage::get_u64(KEY_ASSET_COUNT);
    let mut i = 0u64;
    while i < ast_cnt {
        if let Some(mut a) = load_asset(i) {
            if !a.disposed {
                let cum = ifrs::compute_linear_depreciation(
                    a.cost,
                    a.residual,
                    a.useful_life_blocks,
                    a.acquired_block,
                    now_block,
                );
                let delta = cum.saturating_sub(a.posted_depr);
                if delta > 0 {
                    a.posted_depr = cum;
                    save_asset(i, &a);
                    if a.asset_class == ifrs::ASSET_CLASS_FINITE_INTANGIBLE {
                        intang_delta = intang_delta.saturating_add(delta);
                    } else {
                        ppe_delta = ppe_delta.saturating_add(delta);
                    }
                }
            }
        }
        i += 1;
    }

    let mut rou_delta = 0u64;
    let lse_cnt = storage::get_u64(KEY_LEASE_COUNT);
    let mut l = 0u64;
    while l < lse_cnt {
        if let Some(mut ls) = load_lease(l) {
            if ls.status == 2 {
                let total_blks = (ls.total_periods as u64).saturating_mul(ls.period_blocks);
                let cum = ifrs::compute_linear_depreciation(
                    ls.initial_pv,
                    0,
                    total_blks,
                    ls.start_block,
                    now_block,
                );
                let delta = cum.saturating_sub(ls.posted_amort);
                if delta > 0 {
                    ls.posted_amort = cum;
                    save_lease(l, &ls);
                    rou_delta = rou_delta.saturating_add(delta);
                }
            }
        }
        l += 1;
    }

    if ppe_delta > 0 || rou_delta > 0 || intang_delta > 0 {
        let b = ifrs::derive_depreciation_posting(ppe_delta, rou_delta, intang_delta)?;
        let _ = commit_batch(totals, &b, &me, b"DEPR")?;
        posted_batches += 1;
    }

    // 2. Deferred Contract Revenue (`IFRS 15`)
    let mut def_arms = 0u64;
    let mut def_rel = 0u64;
    let def_cnt = storage::get_u64(KEY_DEF_COUNT);
    let mut d = 0u64;
    while d < def_cnt {
        if let Some(mut dc) = load_def(d) {
            let cum = ifrs::compute_linear_deferred_earned(
                dc.total_amount,
                dc.start_block,
                dc.duration_blocks,
                now_block,
            );
            let delta = cum.saturating_sub(dc.posted_earned);
            if delta > 0 {
                dc.posted_earned = cum;
                save_def(d, &dc);
                if dc.is_related {
                    def_rel = def_rel.saturating_add(delta);
                } else {
                    def_arms = def_arms.saturating_add(delta);
                }
            }
        }
        d += 1;
    }
    if def_arms > 0 {
        let b = ifrs::derive_deferred_revenue_recognition(def_arms, false)?;
        let _ = commit_batch(totals, &b, &me, b"DFRV")?;
        posted_batches += 1;
    }
    if def_rel > 0 {
        let b = ifrs::derive_deferred_revenue_recognition(def_rel, true)?;
        let _ = commit_batch(totals, &b, &me, b"RPRV")?;
        posted_batches += 1;
    }

    // 2b. Multi-Month B2B / Defense Service Contract Milestone Invoices (`1800 Future AR -> 1100 Current AR`)
    let svc_cnt = storage::get_u64(KEY_SVC_COUNT);
    let mut svc_billed_this_sweep = 0u32;
    let mut sc = storage::get_u64(KEY_FIRST_ACTIVE_SVC);
    while sc < svc_cnt && svc_billed_this_sweep < 4 {
        if let Some(mut row) = load_svc(sc) {
            while row.status == 2 && row.billed_months < row.total_months && svc_billed_this_sweep < 4 {
                let next_m = (row.billed_months as u64) + 1;
                let due_at = row.start_block.saturating_add(next_m.saturating_mul(row.month_blocks));
                if now_block < due_at || storage::get_u64(KEY_INVOICE_COUNT) >= MAX_INVOICES {
                    break;
                }
                let _ = bill_single_svc_installment(totals, sc, &mut row, now_block)?;
                posted_batches += 1;
                svc_billed_this_sweep += 1;
            }
        }
        sc += 1;
    }

    // 3. Deterministic Aging ECL (`IFRS 9`)
    let inv_cnt = storage::get_u64(KEY_INVOICE_COUNT);
    let mut target_ecl = 0u64;
    let mut ar = storage::get_u64(KEY_FIRST_OPEN_INVOICE);
    while ar < inv_cnt {
        if let Some(inv) = load_invoice(ar) {
            if inv.status == 2 && inv.open_amount > 0 {
                target_ecl = target_ecl.saturating_add(ifrs::compute_invoice_ecl_amount(
                    inv.open_amount,
                    inv.due_block,
                    now_block,
                ));
            }
        }
        ar += 1;
    }
    let (ecl_dr, ecl_cr) = totals[ACC_ALLOWANCE_ECL as usize];
    let cur_ecl = ecl_cr.saturating_sub(ecl_dr);
    if target_ecl != cur_ecl {
        let b = ifrs::derive_ecl_adjustment(cur_ecl, target_ecl)?;
        let _ = commit_batch(totals, &b, &me, b"ECL9")?;
        posted_batches += 1;
    }

    // 4. Unattributed Bank Deposit Suspense Quarantine (`2900`)
    if let Ok(actual_bank) = query_bank_balance_of_treasury() {
        let booked = booked_cash_u64(totals);
        if actual_bank > booked {
            let unattr = actual_bank - booked;
            let b = ifrs::derive_suspense_quarantine(unattr)?;
            let _ = commit_batch(totals, &b, &me, b"SUSP")?;
            posted_batches += 1;
        }
    }

    Ok(posted_batches)
}

// ============================================================================
// Entrypoint Handlers
// ============================================================================

fn handle_hfs_type(_args: &CalldataReader) -> Result<(), i32> {
    let s = b"IFRS_LEDGER";
    let mut out = [0u8; 96];
    out[31] = 32;
    out[63] = s.len() as u8;
    out[64..64 + s.len()].copy_from_slice(s);
    ret::write(&out);
    Ok(())
}

fn handle_standards_version(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(1);
    Ok(())
}

/// Virgin-custody initialization:
/// Directly calls `treasuryIdentity.initializeWithNickname(self_address(), handle, nickname)` on an
/// uninitialized `Identity` HFS (`KEY_INIT == 0`), proving mathematically that zero prior owners or
/// delegates exist on `treasuryIdentity`!
fn handle_initialize(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 0 {
        return Err(-11);
    }
    let registry = args.address(0).ok_or(-3)?;
    let hfs_registry = args.address(1).ok_or(-3)?;
    let charter = args.address(2).ok_or(-3)?;
    let bank_ledger = args.address(3).ok_or(-3)?;
    let treasury_id = args.address(4).ok_or(-3)?;
    let handle_bytes = args.dynamic_bytes(5).ok_or(-3)?;
    let nick_bytes = args.dynamic_bytes(6).ok_or(-3)?;

    if registry == [0u8; 20]
        || charter == [0u8; 20]
        || bank_ledger == [0u8; 20]
        || treasury_id == [0u8; 20]
        || handle_bytes.is_empty()
        || handle_bytes.len() > 64
        || nick_bytes.is_empty()
        || nick_bytes.len() > 32
    {
        return Err(ERR_CHARTER_MISMATCH);
    }

    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    // Caller must be a director of `charter` (or `charter` itself)
    if caller != charter {
        let is_dir_cd =
            CallEncoder::<64>::new(const { selector("isDirector(address)") }).push_address(&caller);
        if !matches!(call::static_call_bool(&charter, is_dir_cd.as_slice()), Ok(true)) {
            return Err(ERR_MISSING_ROLE);
        }
    }

    // Verify `treasury_id` is deployed from an approved `Identity` WASM `code_hash` in `IdentityRegistry`
    let Some(treas_ch) = context::code_hash_of(&treasury_id) else {
        return Err(ERR_IFRS_CUSTODY_OWNER_MISMATCH);
    };
    let allow_cd = CallEncoder::<64>::new(const {
        selector("isAllowedIdentityCodeHash(bytes32)")
    })
    .push_bytes32(&treas_ch);
    if !matches!(call::static_call_bool(&registry, allow_cd.as_slice()), Ok(true)) {
        return Err(ERR_IFRS_CUSTODY_OWNER_MISMATCH);
    }

    // Initialize `treasuryIdentity` directly with `owner = self_address()`!
    // Reverts if `treasuryIdentity` was ALREADY initialized (`KEY_INIT != 0`), closing any pre-init `setDelegate` backdoor!
    let me = context::self_address();
    let mut init_treas_cd = [0u8; 320];
    let sel = const { selector("initializeWithNickname(address,string,string)") };
    init_treas_cd[0..4].copy_from_slice(&sel);
    init_treas_cd[16..36].copy_from_slice(&me);
    init_treas_cd[60..68].copy_from_slice(&96u64.to_be_bytes());
    let nick_off = 96 + 32 + ((handle_bytes.len() + 31) / 32) * 32;
    init_treas_cd[92..100].copy_from_slice(&(nick_off as u64).to_be_bytes());
    init_treas_cd[124..132].copy_from_slice(&(handle_bytes.len() as u64).to_be_bytes());
    init_treas_cd[132..132 + handle_bytes.len()].copy_from_slice(handle_bytes);
    let p2 = 4 + nick_off;
    init_treas_cd[p2 + 24..p2 + 32].copy_from_slice(&(nick_bytes.len() as u64).to_be_bytes());
    init_treas_cd[p2 + 32..p2 + 32 + nick_bytes.len()].copy_from_slice(nick_bytes);
    let total_cd_len = p2 + 32 + ((nick_bytes.len() + 31) / 32) * 32;

    call::call_raw(&treasury_id, &init_treas_cd[..total_cd_len])
        .map_err(|_| ERR_IFRS_CUSTODY_OWNER_MISMATCH)?;

    // Double-verify `treasuryIdentity.owner() == self_address()`
    let own_cd = CallEncoder::<16>::new(const { selector("owner()") });
    let own_raw = call::static_call_raw(&treasury_id, own_cd.as_slice())
        .map_err(|_| ERR_IFRS_CUSTODY_OWNER_MISMATCH)?;
    if own_raw.len() < 32 || own_raw[12..32] != me {
        return Err(ERR_IFRS_CUSTODY_OWNER_MISMATCH);
    }

    // Best-effort `treasuryIdentity.execute(registry, selfRegisterIdentity(b""))` so virgin
    // HFS-owned corporate treasuries activate automatically on v9 `uniqueIdentityRegistry` without an oracle key!
    {
        let mut self_reg_inner = [0u8; 68];
        self_reg_inner[0..4].copy_from_slice(&const { selector("selfRegisterIdentity(bytes)") });
        self_reg_inner[28..36].copy_from_slice(&32u64.to_be_bytes());
        let mut exec_outer = [0u8; 196];
        exec_outer[0..4].copy_from_slice(&const { selector("execute(address,bytes)") });
        exec_outer[16..36].copy_from_slice(&registry);
        exec_outer[60..68].copy_from_slice(&64u64.to_be_bytes());
        exec_outer[92..100].copy_from_slice(&68u64.to_be_bytes());
        exec_outer[100..168].copy_from_slice(&self_reg_inner);
        let _ = call::call_raw(&treasury_id, &exec_outer);
    }

    // Verify `operatingBankLedger` responds to `balanceOf(treasuryIdentity)`
    let init_bank_bal = {
        let b_cd = CallEncoder::<64>::new(const { selector("balanceOf(address)") })
            .push_address(&treasury_id);
        call::static_call_u64(&bank_ledger, b_cd.as_slice())? / bank_unit_scale(&bank_ledger)
    };

    let now = context::block_number();
    storage::set_address(KEY_REGISTRY, &registry);
    storage::set_address(KEY_HFS_REGISTRY, &hfs_registry);
    storage::set_address(KEY_CHARTER, &charter);
    storage::set_address(KEY_BANK_LEDGER, &bank_ledger);
    storage::set_address(KEY_TREASURY_ID, &treasury_id);
    storage::set_address(KEY_INITIALIZER, &caller);
    storage::set_u64(KEY_VIRGIN_CUSTODY, 1);
    storage::set_u64(KEY_FISCAL_PERIOD, 1);
    storage::set_u64(KEY_PERIOD_START_BLK, now);
    storage::set_u64(KEY_INIT, 1);

    let mut totals = [(0u64, 0u64); COA_COUNT];
    save_coa_totals(&totals);
    if init_bank_bal > 0 {
        let b = ifrs::derive_suspense_quarantine(init_bank_bal)?;
        let _ = commit_batch(&mut totals, &b, &treasury_id, b"INIT")?;
    }

    events::emit(
        &[
            EV_INITIALIZED,
            addr_topic(&charter),
            addr_topic(&bank_ledger),
            addr_topic(&treasury_id),
        ],
        &caller,
    );
    ret::write_bool(true);
    Ok(())
}

// ============================================================================
// Sibling Corporate Module Hooks (`ProductLedger` & `ShareCapital`)
// ============================================================================

fn handle_book_cash_sale(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, charter, caller) =
        require_verified_sibling_module(&HFS_TYPE_PRODUCT_LEDGER, &CAP_MERCHANT_PAYMENT)?;
    let product_id = args.bytes32(0).ok_or(-3)?;
    let buyer = args.address(1).ok_or(-3)?;
    let quantity = args.u64(2).ok_or(-3)?;
    let unit_price = args.u64(3).ok_or(-3)?;
    let total_amount = args.u64(4).ok_or(-3)?;
    if quantity == 0 || unit_price == 0 || total_amount != quantity.saturating_mul(unit_price) {
        return Err(ERR_INVALID_PRODUCT_PARAMS);
    }

    let mut totals = load_coa_totals();
    require_inbound_bank_cash(&totals, total_amount)?;

    let mut cogs = 0u64;
    if let Some(mut inv) = load_inv_sku(&product_id) {
        let (c, rem_u, rem_c) = ifrs::compute_wac_cogs(inv.units_on_hand, inv.carrying_cost, quantity);
        cogs = c;
        inv.units_on_hand = rem_u;
        inv.carrying_cost = rem_c;
        inv.total_units_sold = inv.total_units_sold.saturating_add(quantity);
        save_inv_sku(&product_id, &inv)?;
    }

    let is_rp = detect_related_party(&charter, &buyer);
    if is_rp {
        record_related_party_disclosure(true, total_amount);
    }
    let batch = ifrs::derive_cash_sale(total_amount, cogs, is_rp)?;
    let _ = commit_batch(&mut totals, &batch, &buyer, b"SALE")?;
    let sale_idx =
        append_sku_sale_subledger(&product_id, &buyer, quantity, unit_price, total_amount, &caller);
    ret::write_u64_word(sale_idx);
    Ok(())
}

fn handle_book_inv_from_module(args: &CalldataReader) -> Result<(), i32> {
    let (registry, charter, _caller) =
        require_verified_sibling_module(&HFS_TYPE_PRODUCT_LEDGER, &CAP_MERCHANT_PAYMENT)?;
    let product_id = args.bytes32(0).ok_or(-3)?;
    let supplier = args.address(1).ok_or(-3)?;
    let units = args.u64(2).ok_or(-3)?;
    let total_cost = args.u64(3).ok_or(-3)?;
    let is_cash = args.bool(4).ok_or(-3)?;

    let mut totals = load_coa_totals();
    if is_cash {
        disburse_treasury_cash(&registry, &totals, &supplier, total_cost)?;
    } else {
        require_valid_identity(&registry, &supplier)?;
    }
    if detect_related_party(&charter, &supplier) {
        record_related_party_disclosure(false, total_cost);
    }
    let mut inv = load_inv_sku(&product_id).unwrap_or(InvSkuState {
        units_on_hand: 0,
        carrying_cost: 0,
        total_units_sold: 0,
    });
    inv.units_on_hand = inv
        .units_on_hand
        .checked_add(units)
        .ok_or(ERR_IFRS_ZERO_OR_OVERFLOW)?;
    inv.carrying_cost = inv
        .carrying_cost
        .checked_add(total_cost)
        .ok_or(ERR_IFRS_ZERO_OR_OVERFLOW)?;
    save_inv_sku(&product_id, &inv)?;

    let batch = ifrs::derive_inventory_purchase(units, total_cost, is_cash)?;
    let j_id = commit_batch(&mut totals, &batch, &supplier, b"INVP")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_book_return_from_module(args: &CalldataReader) -> Result<(), i32> {
    let (registry, charter, _caller) =
        require_verified_sibling_module(&HFS_TYPE_PRODUCT_LEDGER, &CAP_MERCHANT_PAYMENT)?;
    let product_id = args.bytes32(0).ok_or(-3)?;
    let buyer = args.address(1).ok_or(-3)?;
    let quantity = args.u64(2).ok_or(-3)?;
    let refund_amount = args.u64(3).ok_or(-3)?;
    if quantity == 0 || refund_amount == 0 {
        return Err(ERR_INVALID_PRODUCT_PARAMS);
    }

    let mut totals = load_coa_totals();
    disburse_treasury_cash(&registry, &totals, &buyer, refund_amount)?;
    if detect_related_party(&charter, &buyer) {
        record_related_party_disclosure(false, refund_amount);
    }

    let mut restocked_cogs = 0u64;
    if let Some(mut inv) = load_inv_sku(&product_id) {
        if inv.units_on_hand > 0 && inv.carrying_cost > 0 {
            restocked_cogs =
                (((inv.carrying_cost as u128) * (quantity as u128)) / (inv.units_on_hand as u128)) as u64;
            restocked_cogs = restocked_cogs.min(refund_amount);
        }
        inv.units_on_hand = inv.units_on_hand.saturating_add(quantity);
        inv.carrying_cost = inv.carrying_cost.saturating_add(restocked_cogs);
        save_inv_sku(&product_id, &inv)?;
    }

    let batch = ifrs::derive_sales_return(refund_amount, restocked_cogs, true)?;
    let j_id = commit_batch(&mut totals, &batch, &buyer, b"RETN")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_book_eq_from_module(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _charter, _caller) =
        require_verified_sibling_module(&HFS_TYPE_SHARE_CAPITAL, &CAP_EQUITY_SETTLEMENT)?;
    let investor = args.address(0).ok_or(-3)?;
    let shares = args.u64(1).ok_or(-3)?;
    let par_per_share = args.u64(2).ok_or(-3)?;
    let total_proceeds = args.u64(3).ok_or(-3)?;

    let mut totals = load_coa_totals();
    require_inbound_bank_cash(&totals, total_proceeds)?;
    let batch = ifrs::derive_equity_issuance(shares, par_per_share, total_proceeds)?;
    let j_id = commit_batch(&mut totals, &batch, &investor, b"EQIS")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_book_buyback_from_module(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _charter, _caller) =
        require_verified_sibling_module(&HFS_TYPE_SHARE_CAPITAL, &CAP_EQUITY_SETTLEMENT)?;
    let seller = args.address(0).ok_or(-3)?;
    let _shares = args.u64(1).ok_or(-3)?;
    let total_paid = args.u64(2).ok_or(-3)?;

    let mut totals = load_coa_totals();
    if booked_cash_u64(&totals) < total_paid {
        return Err(ERR_IFRS_BANK_CASH_SHORTFALL);
    }
    let batch = ifrs::derive_share_buyback(total_paid)?;
    let j_id = commit_batch(&mut totals, &batch, &seller, b"BUYB")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_book_esop_vest_from_module(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _charter, _caller) =
        require_verified_sibling_module(&HFS_TYPE_SHARE_CAPITAL, &CAP_EQUITY_SETTLEMENT)?;
    let employee = args.address(0).ok_or(-3)?;
    let _options_vested = args.u64(1).ok_or(-3)?;
    let fair_value_vested = args.u64(2).ok_or(-3)?;

    let mut totals = load_coa_totals();
    let batch = ifrs::derive_esop_vesting(fair_value_vested)?;
    let j_id = commit_batch(&mut totals, &batch, &employee, b"ESOP")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_book_esop_ex_from_module(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _charter, _caller) =
        require_verified_sibling_module(&HFS_TYPE_SHARE_CAPITAL, &CAP_EQUITY_SETTLEMENT)?;
    let employee = args.address(0).ok_or(-3)?;
    let _shares = args.u64(1).ok_or(-3)?;
    let strike_cash = args.u64(2).ok_or(-3)?;
    let reserve_transfer = args.u64(3).ok_or(-3)?;
    let par_amount = args.u64(4).ok_or(-3)?;

    let mut totals = load_coa_totals();
    if strike_cash > 0 {
        require_inbound_bank_cash(&totals, strike_cash)?;
    }
    let batch = ifrs::derive_esop_exercise(strike_cash, reserve_transfer, par_amount)?;
    let j_id = commit_batch(&mut totals, &batch, &employee, b"EXER")?;
    ret::write_u64_word(j_id);
    Ok(())
}

// ============================================================================
// Corporate Accounting & Atomic Treasury Disbursement Operations
// ============================================================================

fn handle_pay_operating_expense(args: &CalldataReader) -> Result<(), i32> {
    let vendor = args.address(0).ok_or(-3)?;
    let category = args.u64(1).ok_or(-3)? as u8;
    let amount = args.u64(2).ok_or(-3)?;
    let is_cash = args.bool(3).ok_or(-3)?;
    let _invoice_ref = args.bytes32(4).ok_or(-3)?;
    let auth_obj = args.address(5).ok_or(-3)?;

    let ah = disburse_action_hash(1, &vendor, amount, category as u64);
    let (registry, charter, _caller) = require_accounting_ops_auth(&SEL_PAY_OPEX, &ah, &auth_obj)?;

    let batch = ifrs::derive_operating_expense(category, amount, is_cash)?;
    let mut totals = load_coa_totals();
    if is_cash {
        if check_or_trip_top_level_treasury_guard(&registry, &charter, &totals, &vendor, amount)? {
            return Ok(());
        }
        disburse_treasury_cash(&registry, &totals, &vendor, amount)?;
    } else {
        require_valid_identity(&registry, &vendor)?;
    }
    if detect_related_party(&charter, &vendor) {
        record_related_party_disclosure(false, amount);
    }
    match category {
        OPEX_RND => storage::set_u64(KEY_OPEX_RND, storage::get_u64(KEY_OPEX_RND).saturating_add(amount)),
        OPEX_SALES_MARKETING => storage::set_u64(KEY_OPEX_SM, storage::get_u64(KEY_OPEX_SM).saturating_add(amount)),
        OPEX_GENERAL_ADMIN => storage::set_u64(KEY_OPEX_GA, storage::get_u64(KEY_OPEX_GA).saturating_add(amount)),
        _ => {}
    }
    emit_aux_counters();
    let j_id = commit_batch(&mut totals, &batch, &vendor, b"OPEX")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_book_payroll_run(args: &CalldataReader) -> Result<(), i32> {
    let employee_or_payroll_id = args.address(0).ok_or(-3)?;
    let gross_wages = args.u64(1).ok_or(-3)?;
    let is_paid_now = args.bool(2).ok_or(-3)?;
    let _period_ref = args.bytes32(3).ok_or(-3)?;
    let auth_obj = args.address(4).ok_or(-3)?;

    let ah = disburse_action_hash(2, &employee_or_payroll_id, gross_wages, u64::from(is_paid_now));
    let (registry, charter, _caller) =
        require_accounting_ops_auth(&SEL_PAY_PAYROLL, &ah, &auth_obj)?;

    let batch = ifrs::derive_payroll_run(gross_wages, is_paid_now)?;
    let mut totals = load_coa_totals();
    if is_paid_now {
        if check_or_trip_top_level_treasury_guard(
            &registry,
            &charter,
            &totals,
            &employee_or_payroll_id,
            gross_wages,
        )? {
            return Ok(());
        }
        disburse_treasury_cash(&registry, &totals, &employee_or_payroll_id, gross_wages)?;
    } else {
        require_valid_identity(&registry, &employee_or_payroll_id)?;
    }
    if detect_related_party(&charter, &employee_or_payroll_id) {
        record_related_party_disclosure(false, gross_wages);
    }
    let j_id = commit_batch(&mut totals, &batch, &employee_or_payroll_id, b"PAYR")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_settle_accrued_payroll(args: &CalldataReader) -> Result<(), i32> {
    let payee = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let ah = disburse_action_hash(3, &payee, amount, 0);
    let (registry, charter, _caller) =
        require_accounting_ops_auth(&SEL_SETTLE_PAYROLL, &ah, &auth_obj)?;

    let mut totals = load_coa_totals();
    let (dr, cr) = totals[ACC_ACCRUED_PAYROLL as usize];
    if cr.saturating_sub(dr) < amount {
        return Err(ERR_IFRS_ZERO_OR_OVERFLOW);
    }
    if check_or_trip_top_level_treasury_guard(&registry, &charter, &totals, &payee, amount)? {
        return Ok(());
    }
    disburse_treasury_cash(&registry, &totals, &payee, amount)?;
    let batch = ifrs::derive_accrued_payroll_settlement(amount)?;
    let j_id = commit_batch(&mut totals, &batch, &payee, b"SPAY")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_settle_trade_payable(args: &CalldataReader) -> Result<(), i32> {
    let vendor = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let ah = disburse_action_hash(4, &vendor, amount, 0);
    let (registry, charter, _caller) =
        require_accounting_ops_auth(&SEL_SETTLE_AP, &ah, &auth_obj)?;

    let mut totals = load_coa_totals();
    let (dr, cr) = totals[ACC_TRADE_PAYABLES as usize];
    if cr.saturating_sub(dr) < amount {
        return Err(ERR_IFRS_ZERO_OR_OVERFLOW);
    }
    if check_or_trip_top_level_treasury_guard(&registry, &charter, &totals, &vendor, amount)? {
        return Ok(());
    }
    disburse_treasury_cash(&registry, &totals, &vendor, amount)?;
    let batch = ifrs::derive_payable_settlement(amount)?;
    let j_id = commit_batch(&mut totals, &batch, &vendor, b"STAP")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_procure_inventory(args: &CalldataReader) -> Result<(), i32> {
    let product_id = args.bytes32(0).ok_or(-3)?;
    let supplier = args.address(1).ok_or(-3)?;
    let units = args.u64(2).ok_or(-3)?;
    let total_cost = args.u64(3).ok_or(-3)?;
    let is_cash = args.bool(4).ok_or(-3)?;
    let auth_obj = args.address(5).ok_or(-3)?;

    let ah = disburse_action_hash(5, &supplier, total_cost, units);
    let (registry, charter, _caller) =
        require_accounting_ops_auth(&SEL_PROCURE_INV, &ah, &auth_obj)?;

    let batch = ifrs::derive_inventory_purchase(units, total_cost, is_cash)?;
    let mut totals = load_coa_totals();
    if is_cash {
        if check_or_trip_top_level_treasury_guard(&registry, &charter, &totals, &supplier, total_cost)? {
            return Ok(());
        }
        disburse_treasury_cash(&registry, &totals, &supplier, total_cost)?;
    } else {
        require_valid_identity(&registry, &supplier)?;
    }
    if detect_related_party(&charter, &supplier) {
        record_related_party_disclosure(false, total_cost);
    }
    let mut inv = load_inv_sku(&product_id).unwrap_or(InvSkuState {
        units_on_hand: 0,
        carrying_cost: 0,
        total_units_sold: 0,
    });
    inv.units_on_hand = inv
        .units_on_hand
        .checked_add(units)
        .ok_or(ERR_IFRS_ZERO_OR_OVERFLOW)?;
    inv.carrying_cost = inv
        .carrying_cost
        .checked_add(total_cost)
        .ok_or(ERR_IFRS_ZERO_OR_OVERFLOW)?;
    save_inv_sku(&product_id, &inv)?;

    let j_id = commit_batch(&mut totals, &batch, &supplier, b"INVP")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_writedown_inventory_nrv(args: &CalldataReader) -> Result<(), i32> {
    let product_id = args.bytes32(0).ok_or(-3)?;
    let new_nrv_total = args.u64(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let ah = disburse_action_hash(6, &[0u8; 20], new_nrv_total, 0);
    let (_registry, _charter, caller) =
        require_accounting_ops_auth(&SEL_WRITEDOWN_INV, &ah, &auth_obj)?;

    let mut inv = load_inv_sku(&product_id).ok_or(ERR_IFRS_SUBLEDGER_NOT_FOUND)?;
    let (batch, _loss) = ifrs::derive_inventory_nrv_writedown(inv.carrying_cost, new_nrv_total)?;
    inv.carrying_cost = new_nrv_total;
    save_inv_sku(&product_id, &inv)?;

    let mut totals = load_coa_totals();
    let j_id = commit_batch(&mut totals, &batch, &caller, b"NRVW")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_acquire_capital_asset(args: &CalldataReader) -> Result<(), i32> {
    let vendor = args.address(0).ok_or(-3)?;
    let asset_class = args.u64(1).ok_or(-3)? as u8;
    let cost = args.u64(2).ok_or(-3)?;
    let residual = args.u64(3).ok_or(-3)?;
    let useful_life_blocks = args.u64(4).ok_or(-3)?;
    let is_cash = args.bool(5).ok_or(-3)?;
    let _asset_tag = args.bytes32(6).ok_or(-3)?;
    let auth_obj = args.address(7).ok_or(-3)?;

    let ah = disburse_action_hash(7, &vendor, cost, useful_life_blocks);
    let (registry, charter, _caller) =
        require_accounting_ops_auth(&SEL_ACQUIRE_ASSET, &ah, &auth_obj)?;

    let ast_id = storage::get_u64(KEY_ASSET_COUNT);
    if ast_id >= MAX_FIXED_ASSETS {
        return Err(ERR_IFRS_SUBLEDGER_FULL);
    }
    let batch =
        ifrs::derive_capex_acquisition(asset_class, cost, residual, useful_life_blocks, is_cash)?;
    let mut totals = load_coa_totals();
    if is_cash {
        if check_or_trip_top_level_treasury_guard(&registry, &charter, &totals, &vendor, cost)? {
            return Ok(());
        }
        disburse_treasury_cash(&registry, &totals, &vendor, cost)?;
    } else {
        require_valid_identity(&registry, &vendor)?;
    }
    if detect_related_party(&charter, &vendor) {
        record_related_party_disclosure(false, cost);
    }

    save_asset(
        ast_id,
        &CapitalAssetRow {
            asset_class,
            disposed: false,
            cost,
            residual,
            useful_life_blocks,
            acquired_block: context::block_number(),
            posted_depr: 0,
        },
    );
    storage::set_u64(KEY_ASSET_COUNT, ast_id + 1);

    let _ = commit_batch(&mut totals, &batch, &vendor, b"CAPX")?;
    ret::write_u64_word(ast_id);
    Ok(())
}

fn handle_dispose_capital_asset(args: &CalldataReader) -> Result<(), i32> {
    let asset_id = args.u64(0).ok_or(-3)?;
    let buyer = args.address(1).ok_or(-3)?;
    let cash_proceeds = args.u64(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    let ah = disburse_action_hash(8, &buyer, cash_proceeds, asset_id);
    let (_registry, _charter, _caller) =
        require_accounting_ops_auth(&SEL_DISPOSE_ASSET, &ah, &auth_obj)?;

    let mut totals = load_coa_totals();
    let _ = sweep_periodic_accruals_internal(&mut totals)?;
    let mut row = load_asset(asset_id).ok_or(ERR_IFRS_SUBLEDGER_NOT_FOUND)?;
    if row.disposed {
        return Err(ERR_IFRS_SUBLEDGER_NOT_FOUND);
    }
    if cash_proceeds > 0 {
        require_inbound_bank_cash(&totals, cash_proceeds)?;
    }
    let batch =
        ifrs::derive_asset_disposal(row.asset_class, row.cost, row.posted_depr, cash_proceeds)?;
    row.disposed = true;
    save_asset(asset_id, &row);

    let j_id = commit_batch(&mut totals, &batch, &buyer, b"DISP")?;
    ret::write_u64_word(j_id);
    Ok(())
}

/// Step 1 of bilateral `IFRS 16` Lease: Company proposes lease terms (`0` balance-sheet impact until Lessor accepts).
fn handle_propose_lease(args: &CalldataReader) -> Result<(), i32> {
    let lessor = args.address(0).ok_or(-3)?;
    let periodic_payment = args.u64(1).ok_or(-3)?;
    let term_periods = args.u64(2).ok_or(-3)?;
    let period_blocks = args.u64(3).ok_or(-3)?;
    let rate_bps = args.u64(4).ok_or(-3)?;
    let auth_obj = args.address(5).ok_or(-3)?;

    let ah = disburse_action_hash(9, &lessor, periodic_payment, term_periods);
    let (registry, _charter, _caller) =
        require_accounting_ops_auth(&SEL_OFFER_LEASE, &ah, &auth_obj)?;
    require_valid_identity(&registry, &lessor)?;

    let lse_id = storage::get_u64(KEY_LEASE_COUNT);
    if lse_id >= MAX_LEASES {
        return Err(ERR_IFRS_SUBLEDGER_FULL);
    }
    let (_batch, pv) = ifrs::derive_lease_commencement(
        periodic_payment,
        term_periods,
        period_blocks,
        rate_bps,
    )?;

    save_lease(
        lse_id,
        &LeaseRow {
            lessor,
            status: 1, // Proposed — awaiting bilateral Lessor Identity acceptance!
            initial_pv: pv,
            rem_liability: pv,
            periodic_payment,
            rate_bps,
            total_periods: term_periods as u32,
            paid_periods: 0,
            period_blocks,
            start_block: 0,
            posted_amort: 0,
        },
    );
    storage::set_u64(KEY_LEASE_COUNT, lse_id + 1);
    ret::write_u64_word(lse_id);
    Ok(())
}

/// Step 2 of bilateral `IFRS 16` Lease: Lessor `Identity` accepts & commences the lease, posting
/// `Dr 1600 Right-of-Use Asset (PV) / Cr 2500 Lease Liability (PV)`.
fn handle_accept_lease(args: &CalldataReader) -> Result<(), i32> {
    let (registry, _charter) = ensure_active()?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let lease_id = args.u64(0).ok_or(-3)?;
    let mut row = load_lease(lease_id).ok_or(ERR_IFRS_SUBLEDGER_NOT_FOUND)?;
    if row.status != 1 || caller != row.lessor {
        return Err(ERR_IFRS_COUNTERPARTY_CONSENT_REQUIRED);
    }
    let (batch, pv) = ifrs::derive_lease_commencement(
        row.periodic_payment,
        row.total_periods as u64,
        row.period_blocks,
        row.rate_bps,
    )?;
    row.status = 2;
    row.initial_pv = pv;
    row.rem_liability = pv;
    row.start_block = context::block_number();
    save_lease(lease_id, &row);

    let mut totals = load_coa_totals();
    let j_id = commit_batch(&mut totals, &batch, &caller, b"LSEC")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_pay_lease_installment(args: &CalldataReader) -> Result<(), i32> {
    let lease_id = args.u64(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;

    let mut row = load_lease(lease_id).ok_or(ERR_IFRS_SUBLEDGER_NOT_FOUND)?;
    if row.status != 2 || row.paid_periods >= row.total_periods {
        return Err(ERR_IFRS_SUBLEDGER_NOT_FOUND);
    }
    let ah = disburse_action_hash(10, &row.lessor, row.periodic_payment, lease_id);
    let (registry, charter, _caller) =
        require_accounting_ops_auth(&SEL_PAY_LEASE, &ah, &auth_obj)?;

    let is_final = (row.paid_periods + 1) == row.total_periods;
    let (batch, principal, interest) = ifrs::derive_lease_installment(
        row.rem_liability,
        row.periodic_payment,
        row.rate_bps,
        is_final,
    )?;
    let cash_paid = principal.saturating_add(interest);

    let mut totals = load_coa_totals();
    if check_or_trip_top_level_treasury_guard(&registry, &charter, &totals, &row.lessor, cash_paid)? {
        return Ok(());
    }
    disburse_treasury_cash(&registry, &totals, &row.lessor, cash_paid)?;
    if detect_related_party(&charter, &row.lessor) {
        record_related_party_disclosure(false, cash_paid);
    }

    row.rem_liability = row.rem_liability.saturating_sub(principal);
    row.paid_periods += 1;
    if row.rem_liability == 0 || row.paid_periods >= row.total_periods {
        row.status = 3;
    }
    save_lease(lease_id, &row);

    let j_id = commit_batch(&mut totals, &batch, &row.lessor, b"LSEP")?;
    ret::write_u64_word(j_id);
    Ok(())
}

/// Step 1 of bilateral Credit Sale (`IFRS 15` + `IFRS 9`): Company issues an invoice offer (`0` revenue until Buyer accepts!).
/// **Bans** related-party credit invoices (`IAS 24`).
fn handle_issue_credit_invoice(args: &CalldataReader) -> Result<(), i32> {
    let buyer = args.address(0).ok_or(-3)?;
    let product_id = args.bytes32(1).ok_or(-3)?;
    let quantity = args.u64(2).ok_or(-3)?;
    let total_amount = args.u64(3).ok_or(-3)?;
    let due_blocks = args.u64(4).ok_or(-3)?;
    let auth_obj = args.address(5).ok_or(-3)?;

    let ah = disburse_action_hash(11, &buyer, total_amount, due_blocks);
    let (registry, charter, _caller) =
        require_accounting_ops_auth(&SEL_ISSUE_INVOICE, &ah, &auth_obj)?;
    require_valid_identity(&registry, &buyer)?;

    let is_rp = detect_related_party(&charter, &buyer);
    let _ = ifrs::derive_credit_sale(total_amount, 0, due_blocks, is_rp)?;

    let inv_id = storage::get_u64(KEY_INVOICE_COUNT);
    if inv_id >= MAX_INVOICES {
        return Err(ERR_IFRS_SUBLEDGER_FULL);
    }
    save_invoice(
        inv_id,
        &CreditInvoiceRow {
            buyer,
            product_id,
            quantity,
            status: 1, // Offered — awaiting Buyer Identity acceptance!
            original_amount: total_amount,
            open_amount: total_amount,
            issued_block: context::block_number(),
            due_block: due_blocks, // stores duration until accepted
        },
    );
    storage::set_u64(KEY_INVOICE_COUNT, inv_id + 1);
    ret::write_u64_word(inv_id);
    Ok(())
}

/// Step 2 of bilateral Credit Sale: Buyer `Identity` co-accepts the invoice (`msg.sender == buyer`),
/// posting `Dr 1100 Trade Receivables / Cr 4000 Operating Revenue` (+ `IAS 2` WAC COGS if SKU exists).
fn handle_accept_credit_invoice(args: &CalldataReader) -> Result<(), i32> {
    let (registry, charter) = ensure_active()?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let invoice_id = args.u64(0).ok_or(-3)?;
    let mut inv_row = load_invoice(invoice_id).ok_or(ERR_IFRS_SUBLEDGER_NOT_FOUND)?;
    if inv_row.status != 1 || caller != inv_row.buyer {
        return Err(ERR_IFRS_COUNTERPARTY_CONSENT_REQUIRED);
    }
    let is_rp = detect_related_party(&charter, &caller);

    let mut cogs = 0u64;
    if inv_row.product_id != [0u8; 32] && inv_row.quantity > 0 {
        if let Some(mut sku) = load_inv_sku(&inv_row.product_id) {
            let (c, rem_u, rem_c) =
                ifrs::compute_wac_cogs(sku.units_on_hand, sku.carrying_cost, inv_row.quantity);
            cogs = c;
            sku.units_on_hand = rem_u;
            sku.carrying_cost = rem_c;
            sku.total_units_sold = sku.total_units_sold.saturating_add(inv_row.quantity);
            save_inv_sku(&inv_row.product_id, &sku)?;
        }
    }

    let due_duration = inv_row.due_block;
    let batch = ifrs::derive_credit_sale(inv_row.original_amount, cogs, due_duration, is_rp)?;
    let now = context::block_number();
    inv_row.status = 2;
    inv_row.issued_block = now;
    inv_row.due_block = now.saturating_add(due_duration);
    save_invoice(invoice_id, &inv_row);

    let mut totals = load_coa_totals();
    let j_id = commit_batch(&mut totals, &batch, &caller, b"ARIN")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_settle_credit_invoice(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _charter) = ensure_active()?;
    let invoice_id = args.u64(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;

    let mut inv_row = load_invoice(invoice_id).ok_or(ERR_IFRS_SUBLEDGER_NOT_FOUND)?;
    if inv_row.status != 2 || amount == 0 || amount > inv_row.open_amount {
        return Err(ERR_INVALID_PRODUCT_PARAMS);
    }

    let mut totals = load_coa_totals();
    require_inbound_bank_cash(&totals, amount)?;
    let batch = ifrs::derive_receivable_collection(amount)?;

    inv_row.open_amount -= amount;
    if inv_row.open_amount == 0 {
        inv_row.status = 3;
    }
    save_invoice(invoice_id, &inv_row);
    if inv_row.status == 3 {
        advance_first_open_invoice();
    }

    let j_id = commit_batch(&mut totals, &batch, &inv_row.buyer, b"ARCL")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn compute_propose_service_contract_hash(
    client: &[u8; 20],
    contract_tag_word: &[u8; 32],
    monthly_amount: u64,
    total_months: u64,
    month_blocks: u64,
) -> [u8; 32] {
    ActionHasher::<192>::new(&context::self_address(), &ACTION_SIGN_SERVICE_CONTRACT)
        .push_address(client)
        .push_bytes32(contract_tag_word)
        .push_u64(monthly_amount)
        .push_u64(total_months)
        .push_u64(month_blocks)
        .finish()
}

fn handle_hash_propose_service_contract(args: &CalldataReader) -> Result<(), i32> {
    let client = args.address(0).ok_or(-3)?;
    let tag_word = args.bytes32(1).ok_or(-3)?;
    let monthly_amount = args.u64(2).ok_or(-3)?;
    let total_months = args.u64(3).ok_or(-3)?;
    let month_blocks = args.u64(4).ok_or(-3)?;
    ret::write_word(&compute_propose_service_contract_hash(
        &client,
        &tag_word,
        monthly_amount,
        total_months,
        month_blocks,
    ));
    Ok(())
}

/// Stage 1A of Multi-Month B2B / Defense Service Contract (`CorporateCharter` `BOARD_RESOLUTION`):
/// Ratifies contract terms via Board `Authorization` (`ACTION_SIGN_SERVICE_CONTRACT`), enforces `IAS 24`
/// arm's-length counterparty verification, and registers the contract awaiting Client `Identity` co-signature.
fn handle_propose_service_contract(args: &CalldataReader) -> Result<(), i32> {
    let client = args.address(0).ok_or(-3)?;
    let tag_word = args.bytes32(1).ok_or(-3)?;
    let monthly_amount = args.u64(2).ok_or(-3)?;
    let total_months = args.u64(3).ok_or(-3)?;
    let month_blocks = args.u64(4).ok_or(-3)?;
    let auth_obj = args.address(5).ok_or(-3)?;

    let ah = compute_propose_service_contract_hash(
        &client,
        &tag_word,
        monthly_amount,
        total_months,
        month_blocks,
    );
    let (registry, charter, _caller) =
        require_board_level_auth(&SEL_PROPOSE_SVC, &ah, &auth_obj)?;
    require_valid_identity(&registry, &client)?;

    let is_rp = detect_related_party(&charter, &client);
    let _ = ifrs::derive_service_contract_backlog(
        monthly_amount,
        total_months,
        month_blocks,
        is_rp,
    )?;

    let svc_id = storage::get_u64(KEY_SVC_COUNT);
    if svc_id >= MAX_SERVICE_CONTRACTS {
        return Err(ERR_IFRS_SUBLEDGER_FULL);
    }
    let mut contract_tag = [0u8; 24];
    contract_tag.copy_from_slice(&tag_word[0..24]);
    save_svc(
        svc_id,
        &ServiceContractRow {
            client,
            status: 1, // Board-Ratified — awaiting bilateral Client Identity co-signature!
            monthly_amount,
            total_months: total_months as u32,
            billed_months: 0,
            month_blocks,
            start_block: 0,
            last_invoice_id: u64::MAX,
            contract_tag,
        },
    );
    storage::set_u64(KEY_SVC_COUNT, svc_id + 1);
    ret::write_u64_word(svc_id);
    Ok(())
}

/// Stage 1B of Multi-Month B2B / Defense Service Contract (`msg.sender == client`):
/// Client `Identity` co-signs the Board-ratified contract, booking `Dr 1800 Future Contract Receivables`
/// and `Cr 2300 Contract Liabilities` across the full contract value (`monthly_amount * total_months`).
fn handle_cosign_service_contract(args: &CalldataReader) -> Result<(), i32> {
    let (registry, charter) = ensure_active()?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let svc_id = args.u64(0).ok_or(-3)?;
    let mut row = load_svc(svc_id).ok_or(ERR_IFRS_SUBLEDGER_NOT_FOUND)?;
    if row.status != 1 || caller != row.client {
        return Err(ERR_IFRS_COUNTERPARTY_CONSENT_REQUIRED);
    }
    let is_rp = detect_related_party(&charter, &caller);
    let (batch, _total_val) = ifrs::derive_service_contract_backlog(
        row.monthly_amount,
        row.total_months as u64,
        row.month_blocks,
        is_rp,
    )?;

    row.status = 2;
    row.start_block = context::block_number();
    save_svc(svc_id, &row);

    let mut totals = load_coa_totals();
    let j_id = commit_batch(&mut totals, &batch, &caller, b"SVCS")?;
    ret::write_u64_word(j_id);
    Ok(())
}

/// Stage 2 of Multi-Month B2B / Defense Service Contract:
/// Generates the next due monthly `IFRS 9` Receivable Invoice (`1800 Future AR -> 1100 Current AR + 4000 Revenue`).
fn handle_bill_service_contract_month(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _charter) = ensure_active()?;
    let svc_id = args.u64(0).ok_or(-3)?;
    let mut row = load_svc(svc_id).ok_or(ERR_IFRS_SUBLEDGER_NOT_FOUND)?;
    let mut totals = load_coa_totals();
    let inv_id = bill_single_svc_installment(&mut totals, svc_id, &mut row, context::block_number())?;
    ret::write_u64_word(inv_id);
    Ok(())
}

/// Customer purchases a multi-block subscription (`IFRS 15` over-time performance obligation):
/// Verifies `amount` arrived in `treasuryIdentity` and credits `2300 Contract Liabilities` (Deferred Revenue).
fn handle_purchase_subscription(args: &CalldataReader) -> Result<(), i32> {
    let (registry, charter) = ensure_active()?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let plan_code = args.bytes32(0).ok_or(-3)?;
    let duration_blocks = args.u64(1).ok_or(-3)?;
    let amount = args.u64(2).ok_or(-3)?;

    let def_id = storage::get_u64(KEY_DEF_COUNT);
    if def_id >= MAX_DEFERRED_CONTRACTS {
        return Err(ERR_IFRS_SUBLEDGER_FULL);
    }
    let mut totals = load_coa_totals();
    require_inbound_bank_cash(&totals, amount)?;

    let is_rp = detect_related_party(&charter, &caller);
    if is_rp {
        record_related_party_disclosure(true, amount);
    }
    let batch = ifrs::derive_deferred_contract_receipt(amount, duration_blocks)?;

    let mut plan_tag = [0u8; 8];
    plan_tag.copy_from_slice(&plan_code[0..8]);
    save_def(
        def_id,
        &DeferredContractRow {
            customer: caller,
            is_related: is_rp,
            plan_tag,
            total_amount: amount,
            posted_earned: 0,
            start_block: context::block_number(),
            duration_blocks,
        },
    );
    storage::set_u64(KEY_DEF_COUNT, def_id + 1);

    let _ = commit_batch(&mut totals, &batch, &caller, b"SUBS")?;
    ret::write_u64_word(def_id);
    Ok(())
}

/// Step 1 of bilateral `IFRS 9` Term Loan: Company proposes borrowing terms (`0` liability until Lender funds).
fn handle_propose_term_loan(args: &CalldataReader) -> Result<(), i32> {
    let lender = args.address(0).ok_or(-3)?;
    let principal = args.u64(1).ok_or(-3)?;
    let rate_bps = args.u64(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    let ah = disburse_action_hash(12, &lender, principal, rate_bps);
    let (registry, _charter, _caller) =
        require_accounting_ops_auth(&SEL_OFFER_LOAN, &ah, &auth_obj)?;
    require_valid_identity(&registry, &lender)?;
    if principal == 0 || rate_bps > 5_000 {
        return Err(ERR_INVALID_PRODUCT_PARAMS);
    }
    let ln_id = storage::get_u64(KEY_LOAN_COUNT);
    if ln_id >= MAX_LOANS {
        return Err(ERR_IFRS_SUBLEDGER_FULL);
    }
    save_loan(
        ln_id,
        &TermLoanRow {
            lender,
            status: 1,
            initial_principal: principal,
            rem_principal: principal,
            rate_bps,
            start_block: 0,
        },
    );
    storage::set_u64(KEY_LOAN_COUNT, ln_id + 1);
    ret::write_u64_word(ln_id);
    Ok(())
}

/// Step 2 of bilateral `IFRS 9` Term Loan: Lender transfers `principal` into `treasuryIdentity` and calls
/// `fundTermLoan(loanId)`, posting `Dr 1010 Cash / Cr 2600 Term Debt` (`CFF`).
fn handle_fund_term_loan(args: &CalldataReader) -> Result<(), i32> {
    let (registry, _charter) = ensure_active()?;
    let caller = context::msg_sender();
    require_valid_identity(&registry, &caller)?;

    let loan_id = args.u64(0).ok_or(-3)?;
    let mut row = load_loan(loan_id).ok_or(ERR_IFRS_SUBLEDGER_NOT_FOUND)?;
    if row.status != 1 || caller != row.lender {
        return Err(ERR_IFRS_COUNTERPARTY_CONSENT_REQUIRED);
    }
    let mut totals = load_coa_totals();
    require_inbound_bank_cash(&totals, row.initial_principal)?;
    let batch = ifrs::derive_loan_drawdown(row.initial_principal)?;

    row.status = 2;
    row.start_block = context::block_number();
    save_loan(loan_id, &row);

    let j_id = commit_batch(&mut totals, &batch, &caller, b"LOAN")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_pay_debt_service(args: &CalldataReader) -> Result<(), i32> {
    let loan_id = args.u64(0).ok_or(-3)?;
    let principal_paid = args.u64(1).ok_or(-3)?;
    let interest_paid = args.u64(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    let mut row = load_loan(loan_id).ok_or(ERR_IFRS_SUBLEDGER_NOT_FOUND)?;
    if row.status != 2 {
        return Err(ERR_IFRS_SUBLEDGER_NOT_FOUND);
    }
    let total_cash = principal_paid
        .checked_add(interest_paid)
        .ok_or(ERR_IFRS_ZERO_OR_OVERFLOW)?;
    let ah = disburse_action_hash(13, &row.lender, total_cash, loan_id);
    let (registry, charter, _caller) =
        require_accounting_ops_auth(&SEL_PAY_DEBT, &ah, &auth_obj)?;

    let batch = ifrs::derive_debt_service(row.rem_principal, principal_paid, interest_paid)?;
    let mut totals = load_coa_totals();
    if check_or_trip_top_level_treasury_guard(&registry, &charter, &totals, &row.lender, total_cash)? {
        return Ok(());
    }
    disburse_treasury_cash(&registry, &totals, &row.lender, total_cash)?;
    if detect_related_party(&charter, &row.lender) {
        record_related_party_disclosure(false, total_cash);
    }

    row.rem_principal -= principal_paid;
    if row.rem_principal == 0 {
        row.status = 3;
    }
    save_loan(loan_id, &row);

    let j_id = commit_batch(&mut totals, &batch, &row.lender, b"DEBT")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_accrue_income_tax(args: &CalldataReader) -> Result<(), i32> {
    let tax_amount = args.u64(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;

    let ah = disburse_action_hash(14, &[0u8; 20], tax_amount, 0);
    let (_registry, _charter, caller) =
        require_accounting_ops_auth(&SEL_ACCRUE_TAX, &ah, &auth_obj)?;

    let batch = ifrs::derive_current_tax_accrual(tax_amount)?;
    let mut totals = load_coa_totals();
    let j_id = commit_batch(&mut totals, &batch, &caller, b"TAXA")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_pay_income_tax(args: &CalldataReader) -> Result<(), i32> {
    let tax_authority = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let ah = disburse_action_hash(15, &tax_authority, amount, 0);
    let (registry, charter, _caller) =
        require_accounting_ops_auth(&SEL_PAY_TAX, &ah, &auth_obj)?;

    let mut totals = load_coa_totals();
    let (dr, cr) = totals[ACC_TAX_PAYABLE as usize];
    if cr.saturating_sub(dr) < amount {
        return Err(ERR_IFRS_ZERO_OR_OVERFLOW);
    }
    if check_or_trip_top_level_treasury_guard(&registry, &charter, &totals, &tax_authority, amount)? {
        return Ok(());
    }
    disburse_treasury_cash(&registry, &totals, &tax_authority, amount)?;
    let batch = ifrs::derive_income_tax_payment(amount)?;
    let j_id = commit_batch(&mut totals, &batch, &tax_authority, b"TAXP")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_quarantine_suspense_cash(_args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _charter) = ensure_active()?;
    let mut totals = load_coa_totals();
    let actual_bank = query_bank_balance_of_treasury()?;
    let booked = booked_cash_u64(&totals);
    if actual_bank <= booked {
        return Err(ERR_IFRS_NOTHING_TO_POST);
    }
    let unattr = actual_bank - booked;
    let batch = ifrs::derive_suspense_quarantine(unattr)?;
    let treas = storage::get_address(KEY_TREASURY_ID).unwrap_or([0u8; 20]);
    let j_id = commit_batch(&mut totals, &batch, &treas, b"SUSP")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_refund_suspense(args: &CalldataReader) -> Result<(), i32> {
    let recipient = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let ah = disburse_action_hash(16, &recipient, amount, 0);
    let (registry, charter, _caller) =
        require_accounting_ops_auth(&SEL_REFUND_SUSPENSE, &ah, &auth_obj)?;

    let mut totals = load_coa_totals();
    let actual_bank = query_bank_balance_of_treasury()?;
    let booked = booked_cash_u64(&totals);
    if actual_bank > booked {
        let q = ifrs::derive_suspense_quarantine(actual_bank - booked)?;
        let treas = storage::get_address(KEY_TREASURY_ID).unwrap_or([0u8; 20]);
        let _ = commit_batch(&mut totals, &q, &treas, b"SUSP")?;
    }
    let (sdr, scr) = totals[ACC_CASH_SUSPENSE as usize];
    if scr.saturating_sub(sdr) < amount {
        return Err(ERR_IFRS_ZERO_OR_OVERFLOW);
    }
    if check_or_trip_top_level_treasury_guard(&registry, &charter, &totals, &recipient, amount)? {
        return Ok(());
    }
    disburse_treasury_cash(&registry, &totals, &recipient, amount)?;
    let batch = ifrs::derive_suspense_refund(amount)?;
    let j_id = commit_batch(&mut totals, &batch, &recipient, b"RSUS")?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn compute_pay_dividend_hash(recipient: &[u8; 20], amount: u64) -> [u8; 32] {
    disburse_action_hash(17, recipient, amount, 0)
}

fn handle_hash_pay_dividend(args: &CalldataReader) -> Result<(), i32> {
    let recipient = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    ret::write_word(&compute_pay_dividend_hash(&recipient, amount));
    Ok(())
}

fn compute_paid_in_cap_hash(shares: u64, par_per_share: u64, total_proceeds: u64) -> [u8; 32] {
    ActionHasher::<128>::new(&context::self_address(), &ACTION_IFRS_DISBURSE)
        .push_u64(18)
        .push_u64(shares)
        .push_u64(par_per_share)
        .push_u64(total_proceeds)
        .finish()
}

fn handle_hash_record_paid_in_capital(args: &CalldataReader) -> Result<(), i32> {
    let shares = args.u64(0).ok_or(-3)?;
    let par = args.u64(1).ok_or(-3)?;
    let proceeds = args.u64(2).ok_or(-3)?;
    ret::write_word(&compute_paid_in_cap_hash(shares, par, proceeds));
    Ok(())
}

/// Board-governed Paid-In Capital Receipt (`IAS 32`):
/// Requires real bank cash inflow in `treasuryIdentity` (`>= total_proceeds`) and credits strictly
/// `3000 Issued Share Capital` & `3010 Share Premium` (`CFF`), with zero P&L or Retained Earnings impact.
fn handle_record_paid_in_capital(args: &CalldataReader) -> Result<(), i32> {
    let shares = args.u64(0).ok_or(-3)?;
    let par_per_share = args.u64(1).ok_or(-3)?;
    let total_proceeds = args.u64(2).ok_or(-3)?;
    let auth_obj = args.address(3).ok_or(-3)?;

    let ah = compute_paid_in_cap_hash(shares, par_per_share, total_proceeds);
    let (_registry, _charter, caller) =
        require_board_level_auth(&SEL_RECORD_PAID_IN_CAP, &ah, &auth_obj)?;

    let mut totals = load_coa_totals();
    require_inbound_bank_cash(&totals, total_proceeds)?;
    let batch = ifrs::derive_equity_issuance(shares, par_per_share, total_proceeds)?;
    let j_id = commit_batch(&mut totals, &batch, &caller, b"PICP")?;
    ret::write_u64_word(j_id);
    Ok(())
}

/// Board-governed Dividend Disbursement (`IAS 32`):
/// 1. Commits all due periodic accruals (`depreciation`, `ROU`, `deferred revenue`, `ECL`).
/// 2. Reverts if `amount > distributable_profit` (forbidding illegal dividends out of Share Capital or hidden losses!).
/// 3. Disburses `amount` from `treasuryIdentity` and debits `3400 Retained Earnings`.
fn handle_pay_dividend(args: &CalldataReader) -> Result<(), i32> {
    let recipient = args.address(0).ok_or(-3)?;
    let amount = args.u64(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;

    let ah = compute_pay_dividend_hash(&recipient, amount);
    let (registry, charter, _caller) =
        require_board_level_auth(&SEL_PAY_DIVIDEND, &ah, &auth_obj)?;

    let mut totals = load_coa_totals();
    let _ = sweep_periodic_accruals_internal(&mut totals)?;
    let st = ifrs::compile_statements(&totals, &AccrualProjection::default());

    let batch = ifrs::derive_dividend_payment(amount, st.distributable_profit)?;
    if check_or_trip_top_level_treasury_guard(&registry, &charter, &totals, &recipient, amount)? {
        return Ok(());
    }
    disburse_treasury_cash(&registry, &totals, &recipient, amount)?;
    let j_id = commit_batch(&mut totals, &batch, &recipient, b"DIVD")?;
    ret::write_u64_word(j_id);
    Ok(())
}

/// Permissionless Periodic Accrual Crank (`IAS 16/38`, `IFRS 16`, `IFRS 15`, `IFRS 9`, `2900 Suspense`).
fn handle_process_periodic_accruals(_args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _charter) = ensure_active()?;
    let mut totals = load_coa_totals();
    let count = sweep_periodic_accruals_internal(&mut totals)?;
    ret::write_u64_word(count);
    Ok(())
}

fn compute_close_period_hash(period: u64) -> [u8; 32] {
    ActionHasher::<96>::new(&context::self_address(), &ACTION_CLOSE_FISCAL_PERIOD)
        .push_u64(period)
        .finish()
}

fn handle_hash_close_fiscal_period(args: &CalldataReader) -> Result<(), i32> {
    let period = args.u64(0).ok_or(-3)?;
    ret::write_word(&compute_close_period_hash(period));
    Ok(())
}

/// Board-governed Fiscal Period Close (`IAS 1` + `IAS 8`):
/// 1. Commits all due periodic accruals up to `context::block_number()`.
/// 2. Rolls all nominal accounts (`24..=31`) into `3400 Retained Earnings`.
/// 3. Locks the closed period watermark permanently and advances `fiscalPeriod + 1`.
fn handle_close_fiscal_period(args: &CalldataReader) -> Result<(), i32> {
    let auth_obj = args.address(0).ok_or(-3)?;
    let cur_period = storage::get_u64(KEY_FISCAL_PERIOD).max(1);
    let ah = compute_close_period_hash(cur_period);
    let (_registry, _charter, caller) =
        require_board_level_auth(&SEL_CLOSE_PERIOD, &ah, &auth_obj)?;

    let mut totals = load_coa_totals();
    let _ = sweep_periodic_accruals_internal(&mut totals)?;
    let net_inc = ifrs::roll_nominal_accounts_into_retained_earnings(&mut totals)?;
    save_coa_totals(&totals);

    let now = context::block_number();
    storage::set_u64(KEY_LAST_CLOSED_BLK, now);
    storage::set_u64(KEY_PERIOD_START_BLK, now);
    storage::set_u64(KEY_FISCAL_PERIOD, cur_period + 1);
    storage::set_u64(KEY_OPEX_RND, 0);
    storage::set_u64(KEY_OPEX_SM, 0);
    storage::set_u64(KEY_OPEX_GA, 0);
    emit_aux_counters();

    let mut ev = [0u8; 24];
    ev[0..8].copy_from_slice(&cur_period.to_be_bytes());
    ev[8..16].copy_from_slice(&(net_inc.clamp(i64::MIN as i128, i64::MAX as i128) as i64).to_be_bytes());
    ev[16..24].copy_from_slice(&now.to_be_bytes());
    events::emit(&[EV_PERIOD_CLOSED, addr_topic(&caller)], &ev);

    ret::write_u64_word(cur_period + 1);
    Ok(())
}

// ============================================================================
// Financial Statement & Sub-Ledger Snapshot Readers
// ============================================================================

fn clamp_i64_be(v: i128) -> [u8; 8] {
    (v.clamp(i64::MIN as i128, i64::MAX as i128) as i64).to_be_bytes()
}

fn handle_get_financial_statements(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let now = context::block_number();
    let totals = load_coa_totals();
    let proj = compute_live_accrual_projection(&totals, now);
    let st = ifrs::compile_statements(&totals, &proj);

    let mut out = [0u8; STATEMENTS_FRAME_BYTES];
    let period = storage::get_u64(KEY_FISCAL_PERIOD).max(1);
    let p_start = storage::get_u64(KEY_PERIOD_START_BLK);
    let p_closed = storage::get_u64(KEY_LAST_CLOSED_BLK);
    let j_cnt = storage::get_u64(KEY_JOURNAL_COUNT);
    let actual_bank = query_bank_balance_of_treasury().unwrap_or(0);
    let booked_cash = booked_cash_u64(&totals);

    let mut flags = 0u64;
    if st.equation_balanced {
        flags |= 1;
    }
    if st.custody_clean {
        flags |= 2;
    }
    if storage::get_u64(KEY_VIRGIN_CUSTODY) == 1 {
        flags |= 4;
    }
    if storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]) != [0u8; 20] {
        flags |= 8;
    }

    let hdr_u64s = [
        period,
        p_start,
        p_closed,
        now,
        j_cnt,
        actual_bank,
        booked_cash,
        proj.unattributed_bank_inflow,
        proj.bank_custody_shortfall,
        flags,
        get_i64(KEY_CFO_NET) as u64,
        get_i64(KEY_CFI_NET) as u64,
        get_i64(KEY_CFF_NET) as u64,
        storage::get_u64(KEY_RP_TX_CNT),
        storage::get_u64(KEY_RP_INFLOW),
        storage::get_u64(KEY_RP_OUTFLOW),
        storage::get_u64(KEY_OPEX_RND),
        storage::get_u64(KEY_OPEX_SM),
        storage::get_u64(KEY_OPEX_GA),
        proj.unposted_ppe_depr
            .saturating_add(proj.unposted_rou_amort)
            .saturating_add(proj.unposted_intang_amort),
        proj.unposted_deferred_rev_arms
            .saturating_add(proj.unposted_deferred_rev_related),
        proj.target_ecl_allowance,
        storage::get_u64(KEY_SALE_COUNT),
    ];
    let mut h = 0;
    while h < hdr_u64s.len() {
        put_u64(&mut out, h * 8, hdr_u64s[h]);
        h += 1;
    }

    let aggs = [
        st.total_current_assets,
        st.total_non_current_assets,
        st.total_assets,
        st.total_current_liabilities,
        st.total_non_current_liabilities,
        st.total_liabilities,
        st.total_equity,
        st.gross_revenue_arms_length,
        st.gross_revenue_related_party,
        st.net_revenue,
        st.gross_profit,
        st.operating_income_ebit,
        st.net_income,
        st.distributable_profit,
    ];
    let mut a = 0;
    while a < aggs.len() {
        put_bytes(&mut out, 184 + a * 8, &clamp_i64_be(aggs[a]));
        a += 1;
    }

    let mut c = 0;
    while c < COA_COUNT {
        put_bytes(&mut out, 296 + c * 8, &clamp_i64_be(st.normal_balances[c]));
        c += 1;
    }

    put_bytes(&mut out, 552, &storage::get_address(KEY_CHARTER).unwrap_or([0u8; 20]));
    put_bytes(&mut out, 572, &storage::get_address(KEY_BANK_LEDGER).unwrap_or([0u8; 20]));
    put_bytes(&mut out, 592, &storage::get_address(KEY_TREASURY_ID).unwrap_or([0u8; 20]));

    let counts = [
        storage::get_u64(KEY_INV_SKU_COUNT) as u32,
        storage::get_u64(KEY_ASSET_COUNT) as u32,
        storage::get_u64(KEY_LEASE_COUNT) as u32,
        storage::get_u64(KEY_DEF_COUNT) as u32,
        storage::get_u64(KEY_INVOICE_COUNT) as u32,
        storage::get_u64(KEY_LOAN_COUNT) as u32,
        storage::get_u64(KEY_SVC_COUNT) as u32,
    ];
    let mut k = 0;
    while k < counts.len() {
        put_u32(&mut out, 612 + k * 4, counts[k]);
        k += 1;
    }

    ret::write(&out);
    Ok(())
}

#[inline(never)]
fn pack_schedules_into_buf(out: &mut [u8], mut pos: usize, now: u64) -> (usize, [u32; 7]) {
    let inv_cnt = storage::get_u64(KEY_INV_SKU_COUNT).min(MAX_INV_SKUS);
    let mut written_inv = 0u32;
    let mut i = 0u64;
    while i < inv_cnt && pos + 56 <= out.len() {
        let mut sku = [0u8; 32];
        if storage::get_into(inv_idx_key(i).as_slice(), &mut sku) == Some(32) {
            if let Some(st) = load_inv_sku(&sku) {
                let w = encode_inv_sku_wire(&sku, &st);
                out[pos..pos + 56].copy_from_slice(&w);
                pos += 56;
                written_inv += 1;
            }
        }
        i += 1;
    }

    let ast_cnt = storage::get_u64(KEY_ASSET_COUNT).min(MAX_FIXED_ASSETS);
    let mut written_ast = 0u32;
    let mut a = 0u64;
    while a < ast_cnt && pos + 64 <= out.len() {
        if let Some(row) = load_asset(a) {
            let w = encode_asset_wire(a, &row, now);
            out[pos..pos + 64].copy_from_slice(&w);
            pos += 64;
            written_ast += 1;
        }
        a += 1;
    }

    let lse_cnt = storage::get_u64(KEY_LEASE_COUNT).min(MAX_LEASES);
    let mut written_lse = 0u32;
    let mut l = 0u64;
    while l < lse_cnt && pos + 96 <= out.len() {
        if let Some(ls) = load_lease(l) {
            let w = encode_lease_wire(l, &ls);
            out[pos..pos + 96].copy_from_slice(&w);
            pos += 96;
            written_lse += 1;
        }
        l += 1;
    }

    let def_cnt = storage::get_u64(KEY_DEF_COUNT).min(MAX_DEFERRED_CONTRACTS);
    let mut written_def = 0u32;
    let mut d = 0u64;
    while d < def_cnt && pos + 80 <= out.len() {
        if let Some(dc) = load_def(d) {
            let w = encode_def_wire(d, &dc, now);
            out[pos..pos + 80].copy_from_slice(&w);
            pos += 80;
            written_def += 1;
        }
        d += 1;
    }

    let inv_ar_cnt = storage::get_u64(KEY_INVOICE_COUNT).min(MAX_INVOICES);
    let ar_tail = inv_ar_cnt.saturating_sub(MAX_PACKED_INVOICES as u64);
    let mut written_ar = 0u32;
    let mut ar_open = storage::get_u64(KEY_FIRST_OPEN_INVOICE);
    while ar_open < ar_tail
        && (written_ar as usize) < MAX_PACKED_INVOICES
        && pos + 72 <= out.len()
    {
        if let Some(inv) = load_invoice(ar_open) {
            if inv.status != 3 {
                let w = encode_invoice_wire(ar_open, &inv, now);
                out[pos..pos + 72].copy_from_slice(&w);
                pos += 72;
                written_ar += 1;
            }
        }
        ar_open += 1;
    }
    let mut ar = ar_tail;
    while ar < inv_ar_cnt
        && (written_ar as usize) < MAX_PACKED_INVOICES
        && pos + 72 <= out.len()
    {
        if let Some(inv) = load_invoice(ar) {
            let w = encode_invoice_wire(ar, &inv, now);
            out[pos..pos + 72].copy_from_slice(&w);
            pos += 72;
            written_ar += 1;
        }
        ar += 1;
    }

    let ln_cnt = storage::get_u64(KEY_LOAN_COUNT).min(MAX_LOANS);
    let mut written_ln = 0u32;
    let mut ln = 0u64;
    while ln < ln_cnt && pos + 64 <= out.len() {
        if let Some(row) = load_loan(ln) {
            let w = encode_loan_wire(ln, &row);
            out[pos..pos + 64].copy_from_slice(&w);
            pos += 64;
            written_ln += 1;
        }
        ln += 1;
    }

    let svc_cnt = storage::get_u64(KEY_SVC_COUNT).min(MAX_SERVICE_CONTRACTS);
    let svc_tail = svc_cnt.saturating_sub(MAX_PACKED_SERVICE_CONTRACTS as u64);
    let mut written_svc = 0u32;
    let mut sc_act = storage::get_u64(KEY_FIRST_ACTIVE_SVC);
    while sc_act < svc_tail
        && (written_svc as usize) < MAX_PACKED_SERVICE_CONTRACTS
        && pos + 96 <= out.len()
    {
        if let Some(row) = load_svc(sc_act) {
            if row.status != 3 {
                let w = encode_svc_wire(sc_act, &row);
                out[pos..pos + 96].copy_from_slice(&w);
                pos += 96;
                written_svc += 1;
            }
        }
        sc_act += 1;
    }
    let mut sc = svc_tail;
    while sc < svc_cnt
        && (written_svc as usize) < MAX_PACKED_SERVICE_CONTRACTS
        && pos + 96 <= out.len()
    {
        if let Some(row) = load_svc(sc) {
            let w = encode_svc_wire(sc, &row);
            out[pos..pos + 96].copy_from_slice(&w);
            pos += 96;
            written_svc += 1;
        }
        sc += 1;
    }

    (
        pos,
        [
            written_inv,
            written_ast,
            written_lse,
            written_def,
            written_ar,
            written_ln,
            written_svc,
        ],
    )
}

/// Atomic Realtime Event-Sourcing Anchor Snapshot (`getRealtimeAnchorState()`):
/// Returns the exact raw 32-account General Ledger (`512B` `(dr_u64, cr_u64)`), gross & net `IAS 7`
/// cash flow accumulators, `IAS 24` & `OpEx` counters, `actualBank`, governance flags, and all 6
/// sub-ledger schedules in a single frame so front-end UIs can hydrate once at `anchorBlock` and
/// stream 100% of subsequent updates from `IfrsJournalPosted` + `IfrsSubledgerUpdated` + `IfrsFiscalPeriodClosed`
/// event logs and block headers with zero RPC polling!
fn handle_get_realtime_anchor_state(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let now = context::block_number();
    let totals = load_coa_totals();
    let proj = compute_live_accrual_projection(&totals, now);
    let st = ifrs::compile_statements(&totals, &proj);
    let period = storage::get_u64(KEY_FISCAL_PERIOD).max(1);
    let p_start = storage::get_u64(KEY_PERIOD_START_BLK);
    let p_closed = storage::get_u64(KEY_LAST_CLOSED_BLK);
    let j_cnt = storage::get_u64(KEY_JOURNAL_COUNT);
    let actual_bank = query_bank_balance_of_treasury().unwrap_or(0);

    let mut flags = 0u64;
    if st.equation_balanced {
        flags |= 1;
    }
    if st.custody_clean {
        flags |= 2;
    }
    if storage::get_u64(KEY_VIRGIN_CUSTODY) == 1 {
        flags |= 4;
    }
    if storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]) != [0u8; 20] {
        flags |= 8;
    }

    unsafe {
        let out = &mut *core::ptr::addr_of_mut!(SNAP_BUF);
        out[0..ANCHOR_HEADER_BYTES].fill(0);
        let anch_u64s = [
            period,
            p_start,
            p_closed,
            now,
            j_cnt,
            actual_bank,
            flags,
            get_i64(KEY_CFO_NET) as u64,
            get_i64(KEY_CFI_NET) as u64,
            get_i64(KEY_CFF_NET) as u64,
            storage::get_u64(KEY_CFO_IN),
            storage::get_u64(KEY_CFO_OUT),
            storage::get_u64(KEY_CFI_IN),
            storage::get_u64(KEY_CFI_OUT),
            storage::get_u64(KEY_CFF_IN),
            storage::get_u64(KEY_CFF_OUT),
        ];
        let mut h = 0;
        while h < anch_u64s.len() {
            put_u64(out, h * 8, anch_u64s[h]);
            h += 1;
        }
        let aux = encode_aux_counters_wire();
        put_bytes(out, 128, &aux);
        put_bytes(out, 184, &storage::get_address(KEY_CHARTER).unwrap_or([0u8; 20]));
        put_bytes(out, 204, &storage::get_address(KEY_BANK_LEDGER).unwrap_or([0u8; 20]));
        put_bytes(out, 224, &storage::get_address(KEY_TREASURY_ID).unwrap_or([0u8; 20]));

        let mut c = 0usize;
        while c < COA_COUNT {
            let base = ANCHOR_HEADER_BYTES + c * 16;
            put_u64(out, base, totals[c].0);
            put_u64(out, base + 8, totals[c].1);
            c += 1;
        }

        let sched_start = ANCHOR_HEADER_BYTES + COA_COUNT * 16; // 272 + 512 = 784
        let (end_pos, counts) = pack_schedules_into_buf(out, sched_start, now);
        let mut s = 0usize;
        while s < 7 {
            put_u32(out, 244 + s * 4, counts[s]);
            s += 1;
        }
        ret::write(&out[..end_pos]);
    }
    Ok(())
}

fn handle_get_schedules_snapshot(_args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let now = context::block_number();
    unsafe {
        let out = &mut *core::ptr::addr_of_mut!(SNAP_BUF);
        let (pos, counts) = pack_schedules_into_buf(out, 24, now);
        let mut s = 0usize;
        while s < 6 {
            out[s * 4..(s + 1) * 4].copy_from_slice(&counts[s].to_be_bytes());
            s += 1;
        }
        ret::write(&out[..pos]);
    }
    Ok(())
}

fn handle_get_journal_slice(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let offset = args.u64(0).ok_or(-3)?;
    let limit = args.u64(1).ok_or(-3)?.min(MAX_JOURNAL_SLICE);
    let total = storage::get_u64(KEY_JOURNAL_COUNT);

    unsafe {
        let out = &mut *core::ptr::addr_of_mut!(SNAP_BUF);
        out[0..8].copy_from_slice(&total.to_be_bytes());
        let mut written = 0u64;
        let mut pos = 16usize;
        let mut idx = offset;
        while idx < total && written < limit && pos + JOURNAL_ENTRY_BYTES <= out.len() {
            let mut rec = [0u8; JOURNAL_ENTRY_BYTES];
            if storage::get_into(journal_key(idx).as_slice(), &mut rec) == Some(JOURNAL_ENTRY_BYTES)
            {
                out[pos..pos + JOURNAL_ENTRY_BYTES].copy_from_slice(&rec);
                pos += JOURNAL_ENTRY_BYTES;
                written += 1;
            }
            idx += 1;
        }
        out[8..16].copy_from_slice(&written.to_be_bytes());
        ret::write(&out[..pos]);
    }
    Ok(())
}

fn handle_journal_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_JOURNAL_COUNT));
    Ok(())
}

fn handle_associated_charter(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_CHARTER).unwrap_or([0u8; 20]));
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

fn handle_operating_bank_ledger(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_BANK_LEDGER).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_treasury_identity(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_TREASURY_ID).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_total_revenue(_args: &CalldataReader) -> Result<(), i32> {
    let totals = load_coa_totals();
    let proj = compute_live_accrual_projection(&totals, context::block_number());
    let st = ifrs::compile_statements(&totals, &proj);
    let rev = st.net_revenue.max(0).min(u64::MAX as i128) as u64;
    ret::write_u64_word(rev);
    Ok(())
}

fn handle_total_units_sold(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_TOTAL_UNITS_SOLD));
    Ok(())
}

fn handle_sale_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_SALE_COUNT));
    Ok(())
}

fn handle_get_sale(args: &CalldataReader) -> Result<(), i32> {
    let sale_idx = args.u64(0).ok_or(-3)?;
    if sale_idx >= storage::get_u64(KEY_SALE_COUNT) {
        return Err(-62);
    }
    let mut raw = [0u8; SALE_RECORD_LEN];
    if storage::get_into(sale_key(sale_idx).as_slice(), &mut raw) != Some(SALE_RECORD_LEN) {
        return Err(-62);
    }
    let mut out = [0u8; 224];
    out[0..32].copy_from_slice(&raw[0..32]);
    out[44..64].copy_from_slice(&raw[32..52]);
    out[88..96].copy_from_slice(&raw[52..60]);
    out[120..128].copy_from_slice(&raw[60..68]);
    out[152..160].copy_from_slice(&raw[68..76]);
    out[184..192].copy_from_slice(&raw[76..84]);
    out[204..224].copy_from_slice(&raw[84..104]);
    ret::write(&out);
    Ok(())
}

fn handle_product_sales_of(args: &CalldataReader) -> Result<(), i32> {
    let product_id = args.bytes32(0).ok_or(-3)?;
    let (u, r) = load_pair_u64(product_stats_key(&product_id).as_slice());
    let mut out = [0u8; 64];
    out[24..32].copy_from_slice(&u.to_be_bytes());
    out[56..64].copy_from_slice(&r.to_be_bytes());
    ret::write(&out);
    Ok(())
}

fn handle_buyer_purchases_of(args: &CalldataReader) -> Result<(), i32> {
    let buyer = args.address(0).ok_or(-3)?;
    let (u, s) = load_pair_u64(buyer_stats_key(&buyer).as_slice());
    let mut out = [0u8; 64];
    out[24..32].copy_from_slice(&u.to_be_bytes());
    out[56..64].copy_from_slice(&s.to_be_bytes());
    ret::write(&out);
    Ok(())
}

// ============================================================================
// Composable `ConfidentialLedger` (`HFS_TYPE_CONF_LEDGER`) Sibling Bridge
// ============================================================================

const SEL_SET_CONF_LED: [u8; 4] = selector("setConfidentialLedger(address,address)");

fn vshd_stamp_key(batch_tag: &[u8; 32]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"ifrs:vshd:").push(batch_tag)
}

fn handle_set_confidential_ledger(args: &CalldataReader) -> Result<(), i32> {
    let conf_led = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if conf_led == [0u8; 20] {
        return Err(-3);
    }
    let ah = ActionHasher::<128>::new(&context::self_address(), &ACTION_CONFIDENTIAL_BATCH)
        .push_address(&conf_led)
        .finish();
    let _ = require_accounting_ops_auth(&SEL_SET_CONF_LED, &ah, &auth_obj)?;
    let hfs_reg = storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]);
    if hfs_reg != [0u8; 20] {
        require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_CONF_LEDGER, &conf_led)?;
    }
    storage::set_address(KEY_CONF_LEDGER, &conf_led);
    ret::write_bool(true);
    Ok(())
}

fn handle_confidential_ledger(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_address(&storage::get_address(KEY_CONF_LEDGER).unwrap_or([0u8; 20]));
    Ok(())
}

fn handle_book_conf_rollup_from_module(args: &CalldataReader) -> Result<(), i32> {
    let _ = require_verified_sibling_module(&HFS_TYPE_CONF_LEDGER, &CAP_CONFIDENTIAL_LEDGER)?;
    let rollup_kind = args.u64(0).ok_or(-3)?;
    let total_amount = args.u64(1).ok_or(-3)?;
    let is_paid_or_cash = args.bool(2).ok_or(-3)?;

    let mut totals = load_coa_totals();
    let (batch, memo): (BalancedBatch, [u8; 4]) = match rollup_kind {
        1 => (ifrs::derive_payroll_run(total_amount, is_paid_or_cash)?, *b"CPAY"),
        2 => {
            if totals[ACC_ACCRUED_PAYROLL as usize]
                .1
                .saturating_sub(totals[ACC_ACCRUED_PAYROLL as usize].0)
                < total_amount
            {
                return Err(ERR_IFRS_ZERO_OR_OVERFLOW);
            }
            (ifrs::derive_accrued_payroll_settlement(total_amount)?, *b"CSET")
        }
        3 => (
            ifrs::derive_operating_expense(OPEX_RND, total_amount, is_paid_or_cash)?,
            *b"COPX",
        ),
        4 => {
            if totals[ACC_TRADE_PAYABLES as usize]
                .1
                .saturating_sub(totals[ACC_TRADE_PAYABLES as usize].0)
                < total_amount
            {
                return Err(ERR_IFRS_ZERO_OR_OVERFLOW);
            }
            (ifrs::derive_payable_settlement(total_amount)?, *b"CSET")
        }
        5 => (ifrs::derive_confidential_backlog_rollup(total_amount)?, *b"CEPK"),
        6 => (ifrs::derive_confidential_backlog_rollup(total_amount)?, *b"CSVC"),
        7 => (ifrs::derive_service_contract_billing(total_amount)?, *b"CBIL"),
        8 => (ifrs::derive_confidential_trade_ar_rollup(total_amount)?, *b"CAR "),
        9 => {
            let open_ar = totals[ifrs::ACC_TRADE_RECEIVABLES as usize]
                .0
                .saturating_sub(totals[ifrs::ACC_TRADE_RECEIVABLES as usize].1);
            if open_ar < total_amount {
                return Err(ERR_IFRS_ZERO_OR_OVERFLOW);
            }
            require_inbound_bank_cash(&totals, total_amount)?;
            (ifrs::derive_confidential_ar_cash_sweep(total_amount)?, *b"CSWP")
        }
        _ => return Err(-3),
    };

    let j_id = commit_batch(&mut totals, &batch, &[0u8; 20], &memo)?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_fund_shielded_batch_from_module(args: &CalldataReader) -> Result<(), i32> {
    let _ = require_verified_sibling_module(&HFS_TYPE_CONF_LEDGER, &CAP_CONFIDENTIAL_LEDGER)?;
    let batch_tag32 = args.bytes32(0).ok_or(-3)?;
    let total_amount = args.u64(1).ok_or(-3)?;
    let audit_pk = args.bytes32(2).ok_or(-3)?;
    let sum_dleq_slice = args.dynamic_bytes(3).ok_or(-3)?;
    let packed_notes = args.dynamic_bytes(4).ok_or(-3)?;

    if total_amount == 0 || sum_dleq_slice.len() != 64 || packed_notes.len() > 3600 {
        return Err(ERR_IFRS_CONF_PROOF_INVALID);
    }
    let totals = load_coa_totals();
    if booked_cash_u64(&totals) < total_amount {
        return Err(ERR_IFRS_BANK_CASH_SHORTFALL);
    }
    let treas = storage::get_address(KEY_TREASURY_ID).ok_or(-10)?;
    let bank = storage::get_address(KEY_BANK_LEDGER).ok_or(-10)?;
    let charter = storage::get_address(KEY_CHARTER).unwrap_or([0u8; 20]);
    record_or_reject_treasury_outflow(&charter, &bank, total_amount)?;
    let me = context::self_address();

    let notes_hash = hps_sdk::crypto::keccak256_host(packed_notes);
    let mut stamp = [0u8; 60];
    stamp[0..20].copy_from_slice(&treas);
    stamp[20..28].copy_from_slice(&total_amount.to_be_bytes());
    stamp[28..60].copy_from_slice(&notes_hash);
    let sk = vshd_stamp_key(&batch_tag32);
    storage::set(sk.as_slice(), &stamp);

    let pn_pad = (32 - (packed_notes.len() % 32)) % 32;
    let inner_len = 4 + 192 + 96 + 32 + packed_notes.len() + pn_pad;
    let in_pad = (32 - (inner_len % 32)) % 32;
    let outer_len = 4 + 64 + 32 + inner_len + in_pad;

    let res = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(SNAP_BUF);
        // Build inner at `buf[8192 .. 8192 + inner_len]` and outer at `buf[0 .. outer_len]`
        for b in &mut buf[0..outer_len] {
            *b = 0;
        }
        for b in &mut buf[8192..8192 + inner_len] {
            *b = 0;
        }
        let inner = &mut buf[8192..8192 + inner_len];
        inner[0..4].copy_from_slice(&selector(
            "fundVerifiedShieldedBatch(bytes32,uint64,bytes32,bytes,bytes,address)",
        ));
        inner[4..36].copy_from_slice(&batch_tag32);
        inner[60..68].copy_from_slice(&total_amount.to_be_bytes());
        inner[68..100].copy_from_slice(&audit_pk);
        inner[124..132].copy_from_slice(&192u64.to_be_bytes());
        inner[156..164].copy_from_slice(&288u64.to_be_bytes());
        inner[176..196].copy_from_slice(&me);
        inner[220..228].copy_from_slice(&64u64.to_be_bytes());
        inner[228..292].copy_from_slice(sum_dleq_slice);
        inner[316..324].copy_from_slice(&(packed_notes.len() as u64).to_be_bytes());
        inner[324..324 + packed_notes.len()].copy_from_slice(packed_notes);

        buf[0..4].copy_from_slice(&selector("execute(address,bytes)"));
        buf[16..36].copy_from_slice(&bank);
        buf[60..68].copy_from_slice(&64u64.to_be_bytes());
        buf[92..100].copy_from_slice(&(inner_len as u64).to_be_bytes());
        let (left, right) = buf.split_at_mut(8192);
        left[100..100 + inner_len].copy_from_slice(&right[..inner_len]);
        call::call_raw(&treas, &buf[..outer_len])
    };
    storage::set(sk.as_slice(), &[]);
    let raw = res?;
    if raw.len() < 32 {
        return Err(ERR_IFRS_BANK_CASH_SHORTFALL);
    }
    ret::write_u64_word(read_u64_be(raw, 24));
    Ok(())
}

fn handle_is_verified_shielded_batch(args: &CalldataReader) -> Result<(), i32> {
    let batch_tag = args.bytes32(0).ok_or(-3)?;
    let payer = args.address(1).ok_or(-3)?;
    let total_amount = args.u64(2).ok_or(-3)?;
    let notes_hash = args.bytes32(3).ok_or(-3)?;

    let sk = vshd_stamp_key(&batch_tag);
    let mut stamp = [0u8; 60];
    let ok = if storage::get_into(sk.as_slice(), &mut stamp) == Some(60) {
        stamp[0..20] == payer
            && read_u64_be(&stamp, 20) == total_amount
            && stamp[28..60] == notes_hash
    } else {
        false
    };
    ret::write_bool(ok);
    Ok(())
}

// ============================================================================
// Board-Resolution-Activated Pre-Order Crowdfunding (`HFS_TYPE_CROWDFUNDING`)
// ============================================================================

const KEY_CF_COUNT: &[u8] = b"ifrs:cf_cnt";
const SEL_ACTIVATE_CF: [u8; 4] = selector("activateCrowdfundingCampaign(address,address)");
const EV_CF_ACTIVATED: [u8; 32] =
    event_topic("CrowdfundingCampaignRatified(uint64,address,address,bytes32)");

fn cf_ratified_key(cf_addr: &[u8; 20]) -> KeyBuilder<48> {
    KeyBuilder::<48>::new().push(b"ifrs:cf_ok:").push(cf_addr)
}

fn cf_row_key(idx: u64) -> KeyBuilder<24> {
    KeyBuilder::<24>::new().push(b"ifrs:cf_row:").push_u64_be(idx)
}

fn compute_activate_crowdfunding_hash(cf_hps: &[u8; 20], spec_hash: &[u8; 32]) -> [u8; 32] {
    ActionHasher::<160>::new(&context::self_address(), &ACTION_LAUNCH_CROWDFUNDING)
        .push_address(cf_hps)
        .push_bytes32(spec_hash)
        .finish()
}

fn handle_hash_activate_crowdfunding_campaign(args: &CalldataReader) -> Result<(), i32> {
    let cf_hps = args.address(0).ok_or(-3)?;
    let spec_hash = args.bytes32(1).ok_or(-3)?;
    ret::write_word(&compute_activate_crowdfunding_hash(&cf_hps, &spec_hash));
    Ok(())
}

/// Consumes a passed `CorporateCharter` `BOARD_RESOLUTION` (`auth_obj`), registers `cf_hps` in
/// `AccountingLedger`, and invokes `cf_hps.onBoardResolutionActivated(auth_obj, caller)` to
/// transition the pre-order crowdfunding HFS into `STATE_LIVE (2)`.
fn handle_activate_crowdfunding_campaign(args: &CalldataReader) -> Result<(), i32> {
    let cf_hps = args.address(0).ok_or(-3)?;
    let auth_obj = args.address(1).ok_or(-3)?;
    if cf_hps == [0u8; 20] {
        return Err(-3);
    }

    let acc_cd = CallEncoder::<16>::new(const { selector("accountingLedger()") });
    let raw_acc = call::static_call_raw(&cf_hps, acc_cd.as_slice()).map_err(|_| ERR_CHARTER_MISMATCH)?;
    if raw_acc.len() < 32 || raw_acc[12..32] != context::self_address() {
        return Err(ERR_CHARTER_MISMATCH);
    }

    let spec_cd = CallEncoder::<16>::new(const { selector("specHash()") });
    let raw_spec = call::static_call_raw(&cf_hps, spec_cd.as_slice()).map_err(|_| ERR_INVALID_PRODUCT_PARAMS)?;
    if raw_spec.len() < 32 {
        return Err(ERR_INVALID_PRODUCT_PARAMS);
    }
    let mut spec_hash = [0u8; 32];
    spec_hash.copy_from_slice(&raw_spec[..32]);

    let ah = compute_activate_crowdfunding_hash(&cf_hps, &spec_hash);
    let (_registry, _charter, caller) = require_board_level_auth(&SEL_ACTIVATE_CF, &ah, &auth_obj)?;

    let hfs_reg = storage::get_address(KEY_HFS_REGISTRY).unwrap_or([0u8; 20]);
    if hfs_reg != [0u8; 20] {
        require_approved_hfs_code_hash(&hfs_reg, &HFS_TYPE_CROWDFUNDING, &cf_hps)?;
    }

    let cf_id = storage::get_u64(KEY_CF_COUNT);
    storage::set_u64(cf_ratified_key(&cf_hps).as_slice(), 1);
    let mut rec = [0u8; 80];
    rec[0..20].copy_from_slice(&cf_hps);
    rec[20..40].copy_from_slice(&auth_obj);
    rec[40..72].copy_from_slice(&spec_hash);
    put_u64(&mut rec, 72, context::block_number());
    storage::set(cf_row_key(cf_id).as_slice(), &rec);
    storage::set_u64(KEY_CF_COUNT, cf_id + 1);

    let act_cd = CallEncoder::<96>::new(const {
        selector("onBoardResolutionActivated(address,address)")
    })
    .push_address(&auth_obj)
    .push_address(&caller);
    let ok = call::call_bool(&cf_hps, act_cd.as_slice())?;
    if !ok {
        return Err(ERR_AUTH_CONSUME_FAILED);
    }

    events::emit(
        &[
            EV_CF_ACTIVATED,
            u64_topic(cf_id),
            addr_topic(&cf_hps),
            addr_topic(&auth_obj),
        ],
        &spec_hash,
    );
    ret::write_u64_word(cf_id);
    Ok(())
}

/// Invoked by a Board-activated `Crowdfunding` HFS upon `finalizeCampaign` success after sweeping
/// escrowed cash into `treasuryIdentity`: books `Dr 1010 Cash / Cr 2300 Contract Liabilities` (IFRS 15).
fn handle_book_crowdfunding_proceeds(args: &CalldataReader) -> Result<(), i32> {
    let (_registry, _charter) = ensure_active()?;
    let caller = context::msg_sender();
    if storage::get_u64(cf_ratified_key(&caller).as_slice()) != 1 {
        return Err(ERR_UNAUTHORIZED_MODULE);
    }
    let plan_code = args.bytes32(0).ok_or(-3)?;
    let duration_blocks = args.u64(1).ok_or(-3)?;
    let total_amount = args.u64(2).ok_or(-3)?;

    let def_id = storage::get_u64(KEY_DEF_COUNT);
    if def_id >= MAX_DEFERRED_CONTRACTS {
        return Err(ERR_IFRS_SUBLEDGER_FULL);
    }
    let mut totals = load_coa_totals();
    require_inbound_bank_cash(&totals, total_amount)?;
    let batch = ifrs::derive_deferred_contract_receipt(total_amount, duration_blocks)?;

    let mut plan_tag = [0u8; 8];
    plan_tag.copy_from_slice(&plan_code[0..8]);
    save_def(
        def_id,
        &DeferredContractRow {
            customer: caller,
            is_related: false,
            plan_tag,
            total_amount,
            posted_earned: 0,
            start_block: context::block_number(),
            duration_blocks,
        },
    );
    storage::set_u64(KEY_DEF_COUNT, def_id + 1);
    let j_id = commit_batch(&mut totals, &batch, &caller, b"CFND")?;
    ret::write_u64_word(j_id);
    Ok(())
}

/// Invoked by a Board-activated `Crowdfunding` HFS when disbursing an unlocked stretch-goal
/// growth budget line item: transfers cash from `treasuryIdentity` to `vendor` and posts the
/// codified IAS/IFRS journal entry (`1200 Inventory`, `1500 PPE`, or `6400 R&D / S&M / G&A OpEx`).
fn handle_book_crowdfunding_budget_disbursement(args: &CalldataReader) -> Result<(), i32> {
    let (registry, charter) = ensure_active()?;
    let caller = context::msg_sender();
    if storage::get_u64(cf_ratified_key(&caller).as_slice()) != 1 {
        return Err(ERR_UNAUTHORIZED_MODULE);
    }
    let vendor = args.address(0).ok_or(-3)?;
    let ifrs_category = args.u64(1).ok_or(-3)?;
    let amount = args.u64(2).ok_or(-3)?;
    let ref_hash = args.bytes32(3).ok_or(-3)?;

    let mut totals = load_coa_totals();
    disburse_treasury_cash(&registry, &totals, &vendor, amount)?;
    if detect_related_party(&charter, &vendor) {
        record_related_party_disclosure(false, amount);
    }

    let (batch, memo): (BalancedBatch, [u8; 4]) = match ifrs_category {
        1 => {
            let mut inv = load_inv_sku(&ref_hash).unwrap_or(InvSkuState {
                units_on_hand: 0,
                carrying_cost: 0,
                total_units_sold: 0,
            });
            inv.units_on_hand = inv.units_on_hand.saturating_add(1);
            inv.carrying_cost = inv
                .carrying_cost
                .checked_add(amount)
                .ok_or(ERR_IFRS_ZERO_OR_OVERFLOW)?;
            save_inv_sku(&ref_hash, &inv)?;
            (ifrs::derive_inventory_purchase(1, amount, true)?, *b"CMOQ")
        }
        3 if amount >= ifrs::CAPEX_MIN_COST_UNITS => {
            let ast_id = storage::get_u64(KEY_ASSET_COUNT);
            if ast_id >= MAX_FIXED_ASSETS {
                return Err(ERR_IFRS_SUBLEDGER_FULL);
            }
            let b = ifrs::derive_capex_acquisition(
                ifrs::ASSET_CLASS_MACHINERY,
                amount,
                0,
                10_000,
                true,
            )?;
            save_asset(
                ast_id,
                &CapitalAssetRow {
                    asset_class: ifrs::ASSET_CLASS_MACHINERY,
                    disposed: false,
                    cost: amount,
                    residual: 0,
                    useful_life_blocks: 10_000,
                    acquired_block: context::block_number(),
                    posted_depr: 0,
                },
            );
            storage::set_u64(KEY_ASSET_COUNT, ast_id + 1);
            (b, *b"CCPX")
        }
        2 => {
            storage::set_u64(KEY_OPEX_RND, storage::get_u64(KEY_OPEX_RND).saturating_add(amount));
            emit_aux_counters();
            (ifrs::derive_operating_expense(OPEX_RND, amount, true)?, *b"CRND")
        }
        4 => {
            storage::set_u64(KEY_OPEX_GA, storage::get_u64(KEY_OPEX_GA).saturating_add(amount));
            emit_aux_counters();
            (ifrs::derive_operating_expense(OPEX_GENERAL_ADMIN, amount, true)?, *b"CCRT")
        }
        5 | 3 => {
            storage::set_u64(KEY_OPEX_SM, storage::get_u64(KEY_OPEX_SM).saturating_add(amount));
            emit_aux_counters();
            (ifrs::derive_operating_expense(OPEX_SALES_MARKETING, amount, true)?, *b"CGRW")
        }
        _ => return Err(ERR_INVALID_PRODUCT_PARAMS),
    };

    let j_id = commit_batch(&mut totals, &batch, &vendor, &memo)?;
    ret::write_u64_word(j_id);
    Ok(())
}

fn handle_crowdfunding_campaign_count(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(KEY_CF_COUNT));
    Ok(())
}

fn handle_get_crowdfunding_campaign(args: &CalldataReader) -> Result<(), i32> {
    let idx = args.u64(0).ok_or(-3)?;
    let mut rec = [0u8; 80];
    if storage::get_into(cf_row_key(idx).as_slice(), &mut rec) != Some(80) {
        return Err(ERR_IFRS_SUBLEDGER_NOT_FOUND);
    }
    ret::write(&rec);
    Ok(())
}

fn handle_is_ratified_crowdfunding_campaign(args: &CalldataReader) -> Result<(), i32> {
    let cf_hps = args.address(0).ok_or(-3)?;
    ret::write_bool(storage::get_u64(cf_ratified_key(&cf_hps).as_slice()) == 1);
    Ok(())
}

// ============================================================================
// Anti-Salami-Slicing TinyML Treasury Guard + CFO Passkey 2FA + Q32.32 IFRS 9
// ============================================================================

#[rustfmt::skip]
static TGUARD_W1_6X8: [i8; 48] = [
     40,  34,  28,  20,  -30, -24, -18, -12, // f0 single tx spike vs burst budget
     56,  50,  44,  36,  -42, -36, -28, -20, // f1 rolling 120-blk cumulative ratio (salami-slice trap!)
     38,  42,  32,  28,  -26, -24, -18, -14, // f2 rapid burst cadence in 120-blk window
     48,  44,  40,  32,  -34, -30, -24, -18, // f3 unseen recipient accumulation
     42,  38,  34,  26,  -28, -24, -18, -14, // f4 24h (20k-blk) cumulative ratio vs daily cap
    -46, -42, -38, -32,   52,  46,  38,  30, // f5 repeat known vendor / governed counterparty
];
static TGUARD_B1_8: [i32; 8] = [80, 60, 40, 20, 120, 100, 80, 60];

#[rustfmt::skip]
static TGUARD_W2_8X2: [i8; 16] = [
    -44,  48,
    -40,  44,
    -36,  40,
    -30,  34,
     46, -44,
     42, -40,
     36, -34,
     30, -28,
];
static TGUARD_B2_2: [i32; 2] = [250, -250];

// Packed single-slot `KEY_TREASURY_GUARD` (`160` bytes):
// [0]: enabled (`0` or `1`)
// [1]: locked (`0` or `1`)
// [2]: ring_cursor (`0..3`)
// [8..16]: unlock_nonce (`u64` BE)
// [16..24]: burst_budget (`u64` BE)
// [24..32]: daily_cap (`u64` BE)
// [32..40]: burst_start_blk (`u64` BE)
// [40..48]: burst_outflow (`u64` BE)
// [48..56]: daily_start_blk (`u64` BE)
// [56..64]: daily_outflow (`u64` BE)
// [64..68]: burst_tx_cnt (`u32` BE)
// [68..72]: unseen_cnt (`u32` BE)
// [72..80]: last_risk_bps (`u64` BE)
// [80..160]: 4-entry recent payee ring (`4 x 20B`)
const TGUARD_SLOT_BYTES: usize = 160;

struct TreasuryGuardRec {
    enabled: bool,
    locked: bool,
    ring_cur: u8,
    unlock_nonce: u64,
    burst_budget: u64,
    daily_cap: u64,
    burst_start_blk: u64,
    burst_outflow: u64,
    daily_start_blk: u64,
    daily_outflow: u64,
    burst_tx_cnt: u32,
    unseen_cnt: u32,
    last_risk_bps: u64,
    payees: [[u8; 20]; 4],
}

impl TreasuryGuardRec {
    fn load() -> Self {
        let mut b = [0u8; TGUARD_SLOT_BYTES];
        if storage::get_into(KEY_TREASURY_GUARD, &mut b) != Some(TGUARD_SLOT_BYTES) {
            let now = context::block_number();
            return Self {
                enabled: false,
                locked: false,
                ring_cur: 0,
                unlock_nonce: 0,
                burst_budget: 0,
                daily_cap: 0,
                burst_start_blk: now,
                burst_outflow: 0,
                daily_start_blk: now,
                daily_outflow: 0,
                burst_tx_cnt: 0,
                unseen_cnt: 0,
                last_risk_bps: 0,
                payees: [[0u8; 20]; 4],
            };
        }
        let mut payees = [[0u8; 20]; 4];
        let mut i = 0usize;
        while i < 4 {
            payees[i].copy_from_slice(&b[80 + i * 20..80 + (i + 1) * 20]);
            i += 1;
        }
        Self {
            enabled: b[0] == 1,
            locked: b[1] == 1,
            ring_cur: b[2] & 3,
            unlock_nonce: read_u64_be(&b, 8),
            burst_budget: read_u64_be(&b, 16),
            daily_cap: read_u64_be(&b, 24),
            burst_start_blk: read_u64_be(&b, 32),
            burst_outflow: read_u64_be(&b, 40),
            daily_start_blk: read_u64_be(&b, 48),
            daily_outflow: read_u64_be(&b, 56),
            burst_tx_cnt: read_u32_be(&b, 64),
            unseen_cnt: read_u32_be(&b, 68),
            last_risk_bps: read_u64_be(&b, 72),
            payees,
        }
    }

    fn save(&self) {
        let mut b = [0u8; TGUARD_SLOT_BYTES];
        b[0] = u8::from(self.enabled);
        b[1] = u8::from(self.locked);
        b[2] = self.ring_cur & 3;
        put_u64(&mut b, 8, self.unlock_nonce);
        put_u64(&mut b, 16, self.burst_budget);
        put_u64(&mut b, 24, self.daily_cap);
        put_u64(&mut b, 32, self.burst_start_blk);
        put_u64(&mut b, 40, self.burst_outflow);
        put_u64(&mut b, 48, self.daily_start_blk);
        put_u64(&mut b, 56, self.daily_outflow);
        put_u32(&mut b, 64, self.burst_tx_cnt);
        put_u32(&mut b, 68, self.unseen_cnt);
        put_u64(&mut b, 72, self.last_risk_bps);
        let mut i = 0usize;
        while i < 4 {
            b[80 + i * 20..80 + (i + 1) * 20].copy_from_slice(&self.payees[i]);
            i += 1;
        }
        storage::set(KEY_TREASURY_GUARD, &b);
    }

    fn roll_windows(&mut self, now: u64) {
        if now.saturating_sub(self.burst_start_blk) >= TREASURY_BURST_WINDOW_BLOCKS {
            self.burst_start_blk = now;
            self.burst_outflow = 0;
            self.burst_tx_cnt = 0;
            self.unseen_cnt = 0;
        }
        if now.saturating_sub(self.daily_start_blk) >= TREASURY_DAILY_WINDOW_BLOCKS {
            self.daily_start_blk = now;
            self.daily_outflow = 0;
        }
    }

    fn has_seen_payee(&self, payee: &[u8; 20]) -> bool {
        let mut i = 0usize;
        while i < 4 {
            if self.payees[i] == *payee {
                return true;
            }
            i += 1;
        }
        false
    }

    fn remember_payee(&mut self, payee: &[u8; 20]) {
        if self.has_seen_payee(payee) {
            return;
        }
        let idx = (self.ring_cur & 3) as usize;
        self.payees[idx] = *payee;
        self.ring_cur = (self.ring_cur + 1) & 3;
    }
}

fn clamp_i8_feat(v: i64) -> i8 {
    v.clamp(-127, 127) as i8
}

/// Evaluate `6 -> 8 -> 2` `int8` Anomaly MLP (`host_matmul_i8_acc32` + `host_requant_relu_i8`)
/// over candidate `(next_burst_outflow, next_daily_outflow, next_tx_cnt, next_unseen_cnt, is_known_payee)`.
fn compute_treasury_anomaly_bps(
    rec: &TreasuryGuardRec,
    amount: u64,
    next_burst_outflow: u64,
    next_daily_outflow: u64,
    next_tx_cnt: u32,
    next_unseen_cnt: u32,
    is_known_payee: bool,
) -> Result<u64, i32> {
    let eff_burst = rec.burst_budget.max(1);
    let eff_daily = if rec.daily_cap > 0 {
        rec.daily_cap
    } else {
        eff_burst.saturating_mul(4).max(1)
    };
    let f0 = clamp_i8_feat(((amount as i128 * 60) / eff_burst as i128) as i64 - 20);
    let f1 = clamp_i8_feat(((next_burst_outflow as i128 * 64) / eff_burst as i128) as i64 - 24);
    let f2 = clamp_i8_feat((next_tx_cnt as i64) * 18 - 30);
    let f3 = clamp_i8_feat((next_unseen_cnt as i64) * 32 - 20);
    let f4 = clamp_i8_feat(((next_daily_outflow as i128 * 64) / eff_daily as i128) as i64 - 30);
    let f5: i8 = if is_known_payee { 80 } else { -35 };

    let x = [f0, f1, f2, f3, f4, f5];
    let mut h1 = [0i8; 8];
    let mut scratch = [0i32; 8];
    dense_i8_relu(
        &x,
        &TGUARD_W1_6X8,
        &TGUARD_B1_8,
        1,
        6,
        8,
        1,
        8,
        0,
        &mut scratch,
        &mut h1,
    )?;
    let mut logits = [0i32; 2];
    matmul_i8_acc32(&h1, &TGUARD_W2_8X2, Some(&TGUARD_B2_2), 1, 8, 2, &mut logits)?;
    let diff = (logits[1] as i64) - (logits[0] as i64);
    let bps = (5_000i64 + (diff * 5) / 4).clamp(0, 10_000) as u64;
    Ok(bps)
}

/// Top-level precheck invoked AFTER officer/governance auth and BEFORE any subledger or IFRS journal
/// write. When `enabled` and anomalous, permanently commits `locked = 1` to `KEY_TREASURY_GUARD`,
/// emits `EV_TREASURY_CIRCUIT_LOCKED`, writes `0`, and returns `Ok(true)` so `WasmtimeAdapter` commits
/// the circuit-breaker lock without booking any ghost journal entry!
fn check_or_trip_top_level_treasury_guard(
    registry: &[u8; 20],
    charter: &[u8; 20],
    totals: &[(u64, u64); COA_COUNT],
    payee: &[u8; 20],
    amount: u64,
) -> Result<bool, i32> {
    if amount == 0 {
        return Err(ERR_IFRS_ZERO_OR_OVERFLOW);
    }
    let treas = storage::get_address(KEY_TREASURY_ID).ok_or(-10)?;
    if *payee == [0u8; 20] || *payee == treas {
        return Err(ERR_INVALID_PRODUCT_PARAMS);
    }
    require_valid_identity(registry, payee)?;
    if booked_cash_u64(totals) < amount {
        return Err(ERR_IFRS_BANK_CASH_SHORTFALL);
    }

    let mut rec = TreasuryGuardRec::load();
    if !rec.enabled {
        return Ok(false);
    }
    if rec.locked {
        ret::write_u64_word(0);
        return Ok(true);
    }

    let now = context::block_number();
    rec.roll_windows(now);
    let is_known = rec.has_seen_payee(payee) || detect_related_party(charter, payee);
    let next_burst = rec.burst_outflow.saturating_add(amount);
    let next_daily = rec.daily_outflow.saturating_add(amount);
    let next_tx = rec.burst_tx_cnt.saturating_add(1);
    let next_unseen = if is_known {
        rec.unseen_cnt
    } else {
        rec.unseen_cnt.saturating_add(1)
    };
    let risk_bps = compute_treasury_anomaly_bps(
        &rec,
        amount,
        next_burst,
        next_daily,
        next_tx,
        next_unseen,
        is_known,
    )?;

    let hard_cap_hit = (rec.daily_cap > 0 && next_daily > rec.daily_cap)
        || (rec.burst_budget > 0 && next_burst > rec.burst_budget);
    if hard_cap_hit || risk_bps >= TREASURY_ANOMALY_LOCK_BPS {
        rec.locked = true;
        rec.last_risk_bps = risk_bps.max(TREASURY_ANOMALY_LOCK_BPS);
        rec.save();
        let mut ev = [0u8; 16];
        put_u64(&mut ev, 0, amount);
        put_u64(&mut ev, 8, rec.last_risk_bps);
        events::emit(&[EV_TREASURY_CIRCUIT_LOCKED, addr_topic(payee)], &ev);
        ret::write_u64_word(0);
        return Ok(true);
    }
    Ok(false)
}

/// Inner gate inside `disburse_treasury_cash` (covering both allowed top-level calls and cross-contract
/// sibling module calls from `ProductLedger`, `Crowdfunding`, and `ConfidentialLedger`).
fn record_or_reject_treasury_outflow(
    charter: &[u8; 20],
    payee: &[u8; 20],
    amount: u64,
) -> Result<(), i32> {
    let mut rec = TreasuryGuardRec::load();
    if rec.enabled && rec.locked {
        return Err(ERR_TREASURY_CIRCUIT_LOCKED);
    }
    let now = context::block_number();
    rec.roll_windows(now);
    let is_known = rec.has_seen_payee(payee) || detect_related_party(charter, payee);
    let next_burst = rec.burst_outflow.saturating_add(amount);
    let next_daily = rec.daily_outflow.saturating_add(amount);
    let next_tx = rec.burst_tx_cnt.saturating_add(1);
    let next_unseen = if is_known {
        rec.unseen_cnt
    } else {
        rec.unseen_cnt.saturating_add(1)
    };
    let risk_bps = compute_treasury_anomaly_bps(
        &rec,
        amount,
        next_burst,
        next_daily,
        next_tx,
        next_unseen,
        is_known,
    )?;

    if rec.enabled {
        let hard_cap_hit = (rec.daily_cap > 0 && next_daily > rec.daily_cap)
            || (rec.burst_budget > 0 && next_burst > rec.burst_budget);
        if hard_cap_hit || risk_bps >= TREASURY_ANOMALY_LOCK_BPS {
            return Err(ERR_TREASURY_CIRCUIT_LOCKED);
        }
    }

    rec.burst_outflow = next_burst;
    rec.daily_outflow = next_daily;
    rec.burst_tx_cnt = next_tx;
    rec.unseen_cnt = next_unseen;
    rec.last_risk_bps = risk_bps;
    rec.remember_payee(payee);
    rec.save();
    Ok(())
}

fn is_authorized_treasury_officer(charter: &[u8; 20], officer_id: &[u8; 20]) -> bool {
    if *charter == [0u8; 20] || *officer_id == [0u8; 20] {
        return false;
    }
    let dir_cd = CallEncoder::<64>::new(const { selector("isDirector(address)") })
        .push_address(officer_id);
    if matches!(call::static_call_bool(charter, dir_cd.as_slice()), Ok(true)) {
        return true;
    }
    let roles = [ROLE_TREASURY_MANAGER, ROLE_CHIEF_ACCOUNTANT, ROLE_CEO];
    let mut i = 0usize;
    while i < roles.len() {
        let r_cd = CallEncoder::<96>::new(const { selector("hasRole(bytes32,address)") })
            .push_bytes32(&roles[i])
            .push_address(officer_id);
        if matches!(call::static_call_bool(charter, r_cd.as_slice()), Ok(true)) {
            return true;
        }
        i += 1;
    }
    false
}

/// `STATICCALL` into `officer_id.verifyPasskeyAssertion(slotIdx, challenge32, authData, clientDataJson, sig64)`
/// using `SNAP_BUF[0..2048]` so zero heap allocation is needed in `no_std`.
fn verify_officer_passkey_stepup(
    registry: &[u8; 20],
    charter: &[u8; 20],
    officer_id: &[u8; 20],
    slot_idx: u64,
    challenge32: &[u8; 32],
    auth_data: &[u8],
    client_data_json: &[u8],
    sig_raw: &[u8],
) -> Result<(), i32> {
    require_valid_identity(registry, officer_id)?;
    if !is_authorized_treasury_officer(charter, officer_id) {
        return Err(ERR_MISSING_ROLE);
    }
    if sig_raw.len() != 64 || auth_data.len() < 37 || auth_data.len() > 256 || client_data_json.len() > 1024 {
        return Err(ERR_INVALID_PASSKEY_STEPUP);
    }

    let ok = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(SNAP_BUF);
        let head_len = 5 * 32usize;
        let mut tail_len = 0usize;
        buf[0..4 + head_len].fill(0);
        buf[0..4].copy_from_slice(&selector(
            "verifyPasskeyAssertion(uint64,bytes32,bytes,bytes,bytes)",
        ));
        put_u64(buf, 4 + 24, slot_idx);
        buf[4 + 32..4 + 64].copy_from_slice(challenge32);

        let parts = [auth_data, client_data_json, sig_raw];
        let mut p = 0usize;
        while p < 3 {
            let d = parts[p];
            put_u64(buf, 4 + (2 + p) * 32 + 24, (head_len + tail_len) as u64);
            let dst_off = 4 + head_len + tail_len;
            let padded = ((d.len() + 31) / 32) * 32;
            buf[dst_off..dst_off + 32 + padded].fill(0);
            put_u64(buf, dst_off + 24, d.len() as u64);
            buf[dst_off + 32..dst_off + 32 + d.len()].copy_from_slice(d);
            tail_len += 32 + padded;
            p += 1;
        }
        call::static_call_bool(officer_id, &buf[..4 + head_len + tail_len])
            .unwrap_or(false)
    };
    if !ok {
        return Err(ERR_INVALID_PASSKEY_STEPUP);
    }
    Ok(())
}

fn apply_treasury_guard_config(burst_budget: u64, daily_cap: u64, actor: &[u8; 20]) -> Result<(), i32> {
    if burst_budget > 0 && daily_cap > 0 && daily_cap < burst_budget {
        return Err(ERR_INVALID_PRODUCT_PARAMS);
    }
    let mut rec = TreasuryGuardRec::load();
    let now = context::block_number();
    rec.enabled = burst_budget > 0;
    rec.burst_budget = burst_budget;
    rec.daily_cap = daily_cap;
    rec.burst_start_blk = now;
    rec.burst_outflow = 0;
    rec.daily_start_blk = now;
    rec.daily_outflow = 0;
    rec.burst_tx_cnt = 0;
    rec.unseen_cnt = 0;
    rec.last_risk_bps = 0;
    if !rec.enabled {
        rec.locked = false;
    }
    rec.save();

    let mut ev = [0u8; 16];
    put_u64(&mut ev, 0, burst_budget);
    put_u64(&mut ev, 8, daily_cap);
    events::emit(&[EV_TREASURY_GUARD_CONFIGURED, addr_topic(actor)], &ev);
    ret::write_bool(true);
    Ok(())
}

fn handle_configure_treasury_guard(args: &CalldataReader) -> Result<(), i32> {
    let burst_budget = args.u64(0).ok_or(-3)?;
    let daily_cap = args.u64(1).ok_or(-3)?;
    let auth_obj = args.address(2).ok_or(-3)?;
    let ah = disburse_action_hash(90, &[0u8; 20], burst_budget, daily_cap);
    let (_registry, _charter, caller) =
        require_board_level_auth(&SEL_CFG_TGUARD, &ah, &auth_obj)?;
    apply_treasury_guard_config(burst_budget, daily_cap, &caller)
}

fn handle_configure_treasury_guard_passkey(args: &CalldataReader) -> Result<(), i32> {
    let (registry, charter) = ensure_active()?;
    let officer_id = args.address(0).ok_or(-3)?;
    let slot_idx = args.u64(1).ok_or(-3)?;
    let burst_budget = args.u64(2).ok_or(-3)?;
    let daily_cap = args.u64(3).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(4).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(5).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(6).ok_or(-3)?;

    let mut rec = TreasuryGuardRec::load();
    let mut pre = [0u8; 19 + 16 + 20 + 8 + 20 + 8 + 8];
    pre[0..19].copy_from_slice(b"SLX_TREASURY_CFG_V1");
    pre[19..35].copy_from_slice(&context::chain_id());
    pre[35..55].copy_from_slice(&context::self_address());
    pre[55..63].copy_from_slice(&rec.unlock_nonce.to_be_bytes());
    pre[63..83].copy_from_slice(&officer_id);
    pre[83..91].copy_from_slice(&burst_budget.to_be_bytes());
    pre[91..99].copy_from_slice(&daily_cap.to_be_bytes());
    let chal32 = hps_sdk::crypto::sha256(&pre);

    verify_officer_passkey_stepup(
        &registry,
        &charter,
        &officer_id,
        slot_idx,
        &chal32,
        auth_data,
        client_data_json,
        sig_raw,
    )?;
    rec.unlock_nonce = rec.unlock_nonce.saturating_add(1);
    rec.save();
    apply_treasury_guard_config(burst_budget, daily_cap, &officer_id)
}

/// Single-signer (`1-of-1`) hardware Passkey circuit-breaker unlock by an authorized corporate
/// officer (`ROLE_TREASURY_MANAGER`, `ROLE_CHIEF_ACCOUNTANT`, `ROLE_CEO`, or `isDirector`).
fn handle_unlock_treasury_with_passkey(args: &CalldataReader) -> Result<(), i32> {
    let (registry, charter) = ensure_active()?;
    let officer_id = args.address(0).ok_or(-3)?;
    let slot_idx = args.u64(1).ok_or(-3)?;
    let auth_data = args.dynamic_bytes(2).ok_or(-3)?;
    let client_data_json = args.dynamic_bytes(3).ok_or(-3)?;
    let sig_raw = args.dynamic_bytes(4).ok_or(-3)?;

    let mut rec = TreasuryGuardRec::load();
    let mut pre = [0u8; 21 + 16 + 20 + 8 + 20];
    pre[0..21].copy_from_slice(b"SLX_TREASURY_UNLOCK_1");
    pre[21..37].copy_from_slice(&context::chain_id());
    pre[37..57].copy_from_slice(&context::self_address());
    pre[57..65].copy_from_slice(&rec.unlock_nonce.to_be_bytes());
    pre[65..85].copy_from_slice(&officer_id);
    let chal32 = hps_sdk::crypto::sha256(&pre);

    verify_officer_passkey_stepup(
        &registry,
        &charter,
        &officer_id,
        slot_idx,
        &chal32,
        auth_data,
        client_data_json,
        sig_raw,
    )?;

    let now = context::block_number();
    rec.locked = false;
    rec.unlock_nonce = rec.unlock_nonce.saturating_add(1);
    rec.burst_start_blk = now;
    rec.burst_outflow = 0;
    rec.burst_tx_cnt = 0;
    rec.unseen_cnt = 0;
    rec.last_risk_bps = 0;
    rec.save();

    events::emit(
        &[EV_TREASURY_CIRCUIT_UNLOCKED, addr_topic(&officer_id)],
        &rec.unlock_nonce.to_be_bytes(),
    );
    ret::write_bool(true);
    Ok(())
}

fn handle_get_treasury_guard_state(_args: &CalldataReader) -> Result<(), i32> {
    let mut rec = TreasuryGuardRec::load();
    rec.roll_windows(context::block_number());
    let words = [
        u64::from(rec.enabled),
        u64::from(rec.locked),
        rec.unlock_nonce,
        rec.burst_budget,
        rec.daily_cap,
        rec.burst_outflow,
        rec.daily_outflow,
        rec.burst_tx_cnt as u64,
        rec.unseen_cnt as u64,
        rec.last_risk_bps,
    ];
    let mut out = [0u8; 10 * 32];
    let mut i = 0usize;
    while i < 10 {
        put_u64(&mut out, i * 32 + 24, words[i]);
        i += 1;
    }
    ret::write(&out);
    Ok(())
}

// ─── Q32.32 Multi-Stage IFRS 9 Credit Transition Matrix (`host_matmul_q32`) ───
const Q32_ONE: i64 = 1i64 << 32;

const fn q32_bps(bps: i64) -> i64 {
    ((bps as i128 * (Q32_ONE as i128)) / 10_000i128) as i64
}

// Canonical 4x4 row-stochastic IFRS 9 transition probability matrix per period:
//   Stage 1 (Performing)  -> [94.00%,  4.50%,  1.00%,  0.50%]
//   Stage 2A (Early Watch)-> [15.00%, 70.00%, 12.00%,  3.00%]
//   Stage 2B (SICR)       -> [ 3.00%, 12.00%, 65.00%, 20.00%]
//   Stage 3 (Impaired)    -> [ 0.00%,  0.00%,  2.00%, 98.00%]
#[rustfmt::skip]
static IFRS9_TRANSITION_4X4_Q32: [i64; 16] = [
    q32_bps(9_400), q32_bps(  450), q32_bps(  100), q32_bps(   50),
    q32_bps(1_500), q32_bps(7_000), q32_bps(1_200), q32_bps(  300),
    q32_bps(  300), q32_bps(1_200), q32_bps(6_500), q32_bps(2_000),
    q32_bps(    0), q32_bps(    0), q32_bps(  200), q32_bps(9_800),
];

// Stage-conditional LGD * PD loss weights (`[1.50%, 8.00%, 35.00%, 85.00%]`)
static IFRS9_LOSS_WEIGHTS_4X1_Q32: [i64; 4] = [
    q32_bps(150),
    q32_bps(800),
    q32_bps(3_500),
    q32_bps(8_500),
];

/// Compute multi-period `IFRS 9` Expected Credit Loss (`ECL`) via `host_matmul_q32` (`Q32.32` exact
/// `i128` intermediate fixed-point matrix power `E_H = E_0 * P^H`, `ECL = E_H * LGD`).
fn handle_compute_ifrs9_markov_ecl(args: &CalldataReader) -> Result<(), i32> {
    if storage::get_u64(KEY_INIT) != 1 {
        return Err(-10);
    }
    let horizon = args.u64(0).ok_or(-3)?.clamp(1, 12) as usize;
    let now = context::block_number();

    let inv_cnt = storage::get_u64(KEY_INVOICE_COUNT);
    let mut buckets = [0u64; 4];
    let mut det_ecl = 0u64;
    let mut ar = storage::get_u64(KEY_FIRST_OPEN_INVOICE);
    while ar < inv_cnt {
        if let Some(inv) = load_invoice(ar) {
            if inv.status == 2 && inv.open_amount > 0 {
                det_ecl = det_ecl.saturating_add(ifrs::compute_invoice_ecl_amount(
                    inv.open_amount,
                    inv.due_block,
                    now,
                ));
                let overdue = now.saturating_sub(inv.due_block);
                let b_idx = if now <= inv.due_block {
                    0
                } else if overdue <= 500 {
                    1
                } else if overdue <= 2_000 {
                    2
                } else {
                    3
                };
                buckets[b_idx] = buckets[b_idx].saturating_add(inv.open_amount);
            }
        }
        ar += 1;
    }

    // Represent exposure vector in `Q32.32` (`amount << 16` scaled so up to `2^46` fits without overflow,
    // and transition matrix is `Q32.32` `frac_bits = 32` -> exact `amount` scale preserved!)
    let mut cur_vec = [
        (buckets[0].min(1u64 << 45) as i64) << 16,
        (buckets[1].min(1u64 << 45) as i64) << 16,
        (buckets[2].min(1u64 << 45) as i64) << 16,
        (buckets[3].min(1u64 << 45) as i64) << 16,
    ];
    let mut next_vec = [0i64; 4];
    let mut step = 0usize;
    while step < horizon {
        matmul_q32(
            &cur_vec,
            &IFRS9_TRANSITION_4X4_Q32,
            1,
            4,
            4,
            32,
            &mut next_vec,
        )?;
        cur_vec = next_vec;
        step += 1;
    }

    let mut ecl_q16 = [0i64; 1];
    matmul_q32(
        &cur_vec,
        &IFRS9_LOSS_WEIGHTS_4X1_Q32,
        1,
        4,
        1,
        32,
        &mut ecl_q16,
    )?;

    let migrated_stage3 = ((cur_vec[3].max(0) + (1i64 << 15)) >> 16) as u64;
    let markov_ecl = ((ecl_q16[0].max(0) + (1i64 << 15)) >> 16) as u64;

    let words = [
        buckets[0],
        buckets[1],
        buckets[2],
        buckets[3],
        migrated_stage3,
        markov_ecl,
        det_ecl,
    ];
    let mut out = [0u8; 7 * 32];
    let mut i = 0usize;
    while i < 7 {
        put_u64(&mut out, i * 32 + 24, words[i]);
        i += 1;
    }
    ret::write(&out);
    Ok(())
}

// ============================================================================
// Multi-Subroutine Conservation & Anti-Bypass Security Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::governance::{CHARTER_STATE_ACTIVE, ERR_UNAPPROVED_CODE_HASH};
    use hps_sdk::ifrs::{
        ASSET_CLASS_IT_HARDWARE, ERR_IFRS_BELOW_CAPEX_FLOOR,
        ERR_IFRS_INSUFFICIENT_REALIZED_PROFIT, ERR_IFRS_RELATED_PARTY_CREDIT_BANNED,
    };
    use hps_sdk::mock;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    thread_local! {
        static BANK_BALS: RefCell<BTreeMap<[u8; 20], u64>> = RefCell::new(BTreeMap::new());
        static TREAS_INIT: RefCell<Option<[u8; 20]>> = const { RefCell::new(None) };
    }

    fn encode_init_calldata(
        reg: [u8; 20],
        hfs_reg: [u8; 20],
        chr: [u8; 20],
        bank: [u8; 20],
        treas: [u8; 20],
        handle: &str,
        nick: &str,
    ) -> Vec<u8> {
        let mut cd = vec![0u8; 4 + 32 * 11];
        cd[0..4].copy_from_slice(&selector(
            "initialize(address,address,address,address,address,string,string)",
        ));
        cd[16..36].copy_from_slice(&reg);
        cd[48..68].copy_from_slice(&hfs_reg);
        cd[80..100].copy_from_slice(&chr);
        cd[112..132].copy_from_slice(&bank);
        cd[144..164].copy_from_slice(&treas);
        cd[188..196].copy_from_slice(&(224u64).to_be_bytes());
        cd[220..228].copy_from_slice(&(288u64).to_be_bytes());
        cd[252..260].copy_from_slice(&(handle.len() as u64).to_be_bytes());
        cd[260..260 + handle.len()].copy_from_slice(handle.as_bytes());
        cd[316..324].copy_from_slice(&(nick.len() as u64).to_be_bytes());
        cd[324..324 + nick.len()].copy_from_slice(nick.as_bytes());
        cd
    }

    fn read_stmt_i64(frame: &[u8], off: usize) -> i64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&frame[off..off + 8]);
        i64::from_be_bytes(b)
    }

    fn read_stmt_u64(frame: &[u8], off: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&frame[off..off + 8]);
        u64::from_be_bytes(b)
    }

    #[test]
    fn virgin_custody_ifrs_standards_and_anti_bypass_controls_end_to_end() {
        mock::reset();
        BANK_BALS.with(|b| b.borrow_mut().clear());
        TREAS_INIT.with(|t| *t.borrow_mut() = None);

        const REGISTRY: [u8; 20] = [0x10; 20];
        const HFS_REG: [u8; 20] = [0x11; 20];
        const CHARTER: [u8; 20] = [0x20; 20];
        const BANK: [u8; 20] = [0x30; 20];
        const TREAS: [u8; 20] = [0x40; 20];
        const ACC: [u8; 20] = [0x50; 20];
        const PROD_MOD: [u8; 20] = [0x60; 20];
        const ROGUE_MOD: [u8; 20] = [0x66; 20];
        const SHARE_MOD: [u8; 20] = [0x61; 20];

        const FOUNDER_DIR: [u8; 20] = [0x01; 20]; // Director & 60% shareholder (Related Party!)
        const CUSTOMER: [u8; 20] = [0x02; 20]; // Arm's-length customer
        const SUPPLIER: [u8; 20] = [0x03; 20]; // Arm's-length hardware/inventory vendor
        const LESSOR: [u8; 20] = [0x04; 20]; // Arm's-length facility lessor

        fn call_at(target: [u8; 20], sender: [u8; 20], blk: u64, cd: &[u8]) -> (i32, Vec<u8>) {
            mock::set_block_number(blk);
            match mock::transact_as(sender, target, cd) {
                Ok(out) => (0, out),
                Err(rc) => (rc, Vec::new()),
            }
        }

        mock::register_hps(ACC, dispatch_calldata);

        // Mock Virgin Identity HFS for `treasuryIdentity`
        fn treas_dispatch(raw: &[u8]) -> i32 {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("initializeWithNickname(address,string,string)") } {
                let already = TREAS_INIT.with(|t| t.borrow().is_some());
                if already {
                    return -22; // Rejects already-initialized Identity!
                }
                let owner = args.address(0).unwrap();
                TREAS_INIT.with(|t| *t.borrow_mut() = Some(owner));
                return 0;
            }
            if sel == const { selector("owner()") } {
                let owner = TREAS_INIT.with(|t| t.borrow().unwrap_or([0u8; 20]));
                ret::write_address(&owner);
                return 0;
            }
            if sel == const { selector("transferBankBalance(address,address,uint64)") } {
                let caller = context::msg_sender();
                let owner = TREAS_INIT.with(|t| t.borrow().unwrap_or([0u8; 20]));
                if caller != owner {
                    return -21; // ONLY `AccountingLedger` can move cash!
                }
                let _bank = args.address(0).unwrap();
                let to = args.address(1).unwrap();
                let amt = args.u64(2).unwrap();
                let me = context::self_address();
                let ok = BANK_BALS.with(|b| {
                    let mut map = b.borrow_mut();
                    let cur = *map.get(&me).unwrap_or(&0);
                    if cur < amt {
                        return false;
                    }
                    map.insert(me, cur - amt);
                    *map.entry(to).or_insert(0) += amt;
                    true
                });
                if !ok {
                    return -16;
                }
                ret::write_bool(true);
                return 0;
            }
            -2
        }
        mock::register_hps(TREAS, treas_dispatch);

        const PROD_HASH: [u8; 32] = [0xC1; 32];
        const SHARE_HASH: [u8; 32] = [0xC2; 32];
        const ROGUE_HASH: [u8; 32] = [0xEE; 32];
        fn prod_dispatch(_raw: &[u8]) -> i32 { 0 }
        fn rogue_dispatch(_raw: &[u8]) -> i32 { -99 }
        fn share_dispatch(_raw: &[u8]) -> i32 { 1 }
        mock::register_hps_with_code_hash(PROD_MOD, PROD_HASH, prod_dispatch);
        mock::register_hps_with_code_hash(ROGUE_MOD, ROGUE_HASH, rogue_dispatch);
        mock::register_hps_with_code_hash(SHARE_MOD, SHARE_HASH, share_dispatch);

        mock::register_hps(REGISTRY, |raw| {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("isValidIdentity(address)") } {
                ret::write_bool(true);
                return 0;
            }
            if sel == const { selector("isAllowedIdentityCodeHash(bytes32)") } {
                let ch = args.bytes32(0).unwrap();
                ret::write_bool(ch == mock::dispatch_code_hash(treas_dispatch));
                return 0;
            }
            -2
        });

        mock::register_hps(HFS_REG, |raw| {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("allowedAbiVersion(bytes32,bytes32)") } {
                let tid = args.bytes32(0).unwrap();
                let ch = args.bytes32(1).unwrap();
                let ok = (tid == HFS_TYPE_PRODUCT_LEDGER && ch == PROD_HASH)
                    || (tid == HFS_TYPE_SHARE_CAPITAL && ch == SHARE_HASH);
                ret::write_u64_word(if ok { 1 } else { 0 });
                return 0;
            }
            -2
        });

        mock::register_hps(CHARTER, |raw| {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("state()") } {
                ret::write_u64_word(CHARTER_STATE_ACTIVE);
                return 0;
            }
            if sel == const { selector("directorCount()") } {
                ret::write_u64_word(1);
                return 0;
            }
            if sel == const { selector("isDirector(address)") } {
                ret::write_bool(args.address(0).unwrap() == FOUNDER_DIR);
                return 0;
            }
            if sel == const { selector("hasRole(bytes32,address)") } {
                ret::write_bool(args.address(1).unwrap() == FOUNDER_DIR);
                return 0;
            }
            if sel == const { selector("getFunctionAuth(address,bytes4)") } {
                ret::write_word(&[0u8; 32]);
                return 0;
            }
            if sel == const { selector("isAuthorizedModule(address,bytes32)") } {
                let m = args.address(0).unwrap();
                // Even if Charter authorized `ROGUE_MOD`, `HfsRegistry` code_hash gate must block it!
                ret::write_bool(m == PROD_MOD || m == SHARE_MOD || m == ROGUE_MOD);
                return 0;
            }
            if sel == const { selector("convertedCommonTotals(address)") } {
                let who = args.address(0).unwrap();
                let mut out = [0u8; 64];
                let h: u64 = if who == FOUNDER_DIR { 60_000 } else { 0 };
                out[24..32].copy_from_slice(&h.to_be_bytes());
                out[56..64].copy_from_slice(&100_000u64.to_be_bytes());
                ret::write(&out);
                return 0;
            }
            -2
        });

        mock::register_hps(BANK, |raw| {
            let Some((sel, args)) = CalldataReader::parse(raw) else { return -1; };
            if sel == const { selector("balanceOf(address)") } {
                let a = args.address(0).unwrap();
                let bal = BANK_BALS.with(|b| *b.borrow().get(&a).unwrap_or(&0));
                ret::write_u64_word(bal);
                return 0;
            }
            -2
        });

        // EXPLOIT CHECK 1: Pre-initialized `treasuryIdentity` (potential hidden `setDelegate` backdoor) MUST REVERT!
        TREAS_INIT.with(|t| *t.borrow_mut() = Some(FOUNDER_DIR));
        let init_cd = encode_init_calldata(
            REGISTRY,
            HFS_REG,
            CHARTER,
            BANK,
            TREAS,
            "acme_treasury",
            "Acme Treasury",
        );
        let (rc_bad_treas, _) = call_at(ACC, FOUNDER_DIR, 100, &init_cd);
        assert_eq!(rc_bad_treas, ERR_IFRS_CUSTODY_OWNER_MISMATCH);

        // Reset `treasuryIdentity` to virgin state (`KEY_INIT == 0`) -> succeeds and locks `owner = ACC`!
        TREAS_INIT.with(|t| *t.borrow_mut() = None);
        let (rc_init, _) = call_at(ACC, FOUNDER_DIR, 100, &init_cd);
        assert_eq!(rc_init, 0);
        assert_eq!(TREAS_INIT.with(|t| *t.borrow()), Some(ACC));

        // EXPLOIT CHECK 2: Rogue module with unapproved `code_hash` rejected even if Charter authorized it!
        let sku_1 = keccak256(b"SKU-QUANTUM-BLADE");
        let rogue_sale_cd = CallEncoder::<192>::new(const {
            selector("bookCashSale(bytes32,address,uint64,uint64,uint64)")
        })
        .push_bytes32(&sku_1)
        .push_address(&CUSTOMER)
        .push_u64(1)
        .push_u64(5_000)
        .push_u64(5_000);
        let (rc_rogue, _) = call_at(ACC, ROGUE_MOD, 101, rogue_sale_cd.as_slice());
        assert_eq!(rc_rogue, ERR_UNAPPROVED_CODE_HASH);

        // EXPLOIT CHECK 3: Phantom cash inflow (`bookCashSale` without real bank transfer) rejected!
        let (rc_phantom, _) = call_at(ACC, PROD_MOD, 101, rogue_sale_cd.as_slice());
        assert_eq!(rc_phantom, ERR_IFRS_BANK_CASH_SHORTFALL);

        // 1. IAS 32 Equity Issuance via `ShareCapital` (`500,000` SGD deposited into `treasuryIdentity`)
        BANK_BALS.with(|b| b.borrow_mut().insert(TREAS, 500_000));
        let eq_cd = CallEncoder::<160>::new(const {
            selector("bookEquityIssuanceFromModule(address,uint64,uint64,uint64)")
        })
        .push_address(&FOUNDER_DIR)
        .push_u64(100_000)
        .push_u64(1)
        .push_u64(500_000);
        let (rc_eq, _) = call_at(ACC, SHARE_MOD, 102, eq_cd.as_slice());
        assert_eq!(rc_eq, 0);

        // 2. IAS 16 CapEx: micro-OpEx capitalization rejected; valid `120,000` IT Hardware disburses cash atomically!
        let bad_capex_cd = CallEncoder::<288>::new(const {
            selector("acquireCapitalAsset(address,uint64,uint64,uint64,uint64,bool,bytes32,address)")
        })
        .push_address(&SUPPLIER)
        .push_u64(ASSET_CLASS_IT_HARDWARE as u64)
        .push_u64(800)
        .push_u64(0)
        .push_u64(1_000)
        .push_bool(true)
        .push_bytes32(&[0xAA; 32])
        .push_address(&[0u8; 20]);
        let (rc_bad_capx, _) = call_at(ACC, FOUNDER_DIR, 105, bad_capex_cd.as_slice());
        assert_eq!(rc_bad_capx, ERR_IFRS_BELOW_CAPEX_FLOOR);

        let good_capex_cd = CallEncoder::<288>::new(const {
            selector("acquireCapitalAsset(address,uint64,uint64,uint64,uint64,bool,bytes32,address)")
        })
        .push_address(&SUPPLIER)
        .push_u64(ASSET_CLASS_IT_HARDWARE as u64)
        .push_u64(120_000)
        .push_u64(0)
        .push_u64(1_200)
        .push_bool(true)
        .push_bytes32(&[0xAA; 32])
        .push_address(&[0u8; 20]);
        let (rc_capx, _) = call_at(ACC, FOUNDER_DIR, 110, good_capex_cd.as_slice());
        assert_eq!(rc_capx, 0);
        assert_eq!(BANK_BALS.with(|b| *b.borrow().get(&SUPPLIER).unwrap_or(&0)), 120_000);

        // 3. IAS 2 Inventory Procurement (`50` units @ `1,000` = `50,000` SGD paid from `treasuryIdentity`)
        let inv_cd = CallEncoder::<224>::new(const {
            selector("procureInventory(bytes32,address,uint64,uint64,bool,address)")
        })
        .push_bytes32(&sku_1)
        .push_address(&SUPPLIER)
        .push_u64(50)
        .push_u64(50_000)
        .push_bool(true)
        .push_address(&[0u8; 20]);
        let (rc_inv, _) = call_at(ACC, FOUNDER_DIR, 112, inv_cd.as_slice());
        assert_eq!(rc_inv, 0);

        // 4. IFRS 15 + IAS 2 WAC Sale: Customer buys 10 units @ `2,500` = `25,000` (auto COGS = `10,000`)
        BANK_BALS.with(|b| *b.borrow_mut().get_mut(&TREAS).unwrap() += 25_000);
        let sale_cd = CallEncoder::<192>::new(const {
            selector("bookCashSale(bytes32,address,uint64,uint64,uint64)")
        })
        .push_bytes32(&sku_1)
        .push_address(&CUSTOMER)
        .push_u64(10)
        .push_u64(2_500)
        .push_u64(25_000);
        let (rc_sale, _) = call_at(ACC, PROD_MOD, 115, sale_cd.as_slice());
        assert_eq!(rc_sale, 0);

        // Take an event-sourcing anchor snapshot right here (`block = 115`), then verify that EVERY
        // subsequent transaction and block tick can reconstruct 100% of `getFinancialStatements()`
        // purely from `mock::events()[ev_cursor..]` without reading storage!
        let anchor_cd = CallEncoder::<16>::new(const { selector("getRealtimeAnchorState()") });
        let (rc_anc, anc_raw) = call_at(ACC, CUSTOMER, 115, anchor_cd.as_slice());
        assert_eq!(rc_anc, 0);
        assert!(anc_raw.len() >= ANCHOR_HEADER_BYTES + COA_COUNT * 16);
        let mut ev_cursor = mock::events().len();

        struct ClientStreamState {
            period: u64,
            journal_cnt: u64,
            cfo_net: i64,
            cfi_net: i64,
            cff_net: i64,
            aux: [u64; 7],
            totals: [(u64, u64); COA_COUNT],
            assets: BTreeMap<u64, CapitalAssetRow>,
            leases: BTreeMap<u64, LeaseRow>,
            defs: BTreeMap<u64, DeferredContractRow>,
            invoices: BTreeMap<u64, CreditInvoiceRow>,
        }

        let u32_be = |b: &[u8], o: usize| -> u32 {
            u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
        };
        let mut client = {
            let mut totals = [(0u64, 0u64); COA_COUNT];
            for c in 0..COA_COUNT {
                let base = ANCHOR_HEADER_BYTES + c * 16;
                totals[c] = (read_stmt_u64(&anc_raw, base), read_stmt_u64(&anc_raw, base + 8));
            }
            let mut aux = [0u64; 7];
            for k in 0..7 {
                aux[k] = read_stmt_u64(&anc_raw, 128 + k * 8);
            }
            let c_inv = u32_be(&anc_raw, 244) as usize;
            let c_ast = u32_be(&anc_raw, 248) as usize;
            let c_lse = u32_be(&anc_raw, 252) as usize;
            let c_def = u32_be(&anc_raw, 256) as usize;
            let c_ar = u32_be(&anc_raw, 260) as usize;
            let mut pos = ANCHOR_HEADER_BYTES + COA_COUNT * 16 + c_inv * 56;
            let mut assets = BTreeMap::new();
            for _ in 0..c_ast {
                let id = read_stmt_u64(&anc_raw, pos);
                assets.insert(
                    id,
                    CapitalAssetRow {
                        asset_class: anc_raw[pos + 8],
                        disposed: anc_raw[pos + 9] != 0,
                        cost: read_stmt_u64(&anc_raw, pos + 16),
                        residual: read_stmt_u64(&anc_raw, pos + 24),
                        useful_life_blocks: read_stmt_u64(&anc_raw, pos + 32),
                        acquired_block: read_stmt_u64(&anc_raw, pos + 40),
                        posted_depr: read_stmt_u64(&anc_raw, pos + 48),
                    },
                );
                pos += 64;
            }
            let mut leases = BTreeMap::new();
            for _ in 0..c_lse {
                let id = read_stmt_u64(&anc_raw, pos);
                let mut lessor = [0u8; 20];
                lessor.copy_from_slice(&anc_raw[pos + 8..pos + 28]);
                leases.insert(
                    id,
                    LeaseRow {
                        lessor,
                        status: anc_raw[pos + 28],
                        initial_pv: read_stmt_u64(&anc_raw, pos + 32),
                        rem_liability: read_stmt_u64(&anc_raw, pos + 40),
                        periodic_payment: read_stmt_u64(&anc_raw, pos + 48),
                        rate_bps: read_stmt_u64(&anc_raw, pos + 56),
                        total_periods: u32_be(&anc_raw, pos + 64),
                        paid_periods: u32_be(&anc_raw, pos + 68),
                        period_blocks: read_stmt_u64(&anc_raw, pos + 72),
                        start_block: read_stmt_u64(&anc_raw, pos + 80),
                        posted_amort: read_stmt_u64(&anc_raw, pos + 88),
                    },
                );
                pos += 96;
            }
            pos += c_def * 80 + c_ar * 72;
            let _ = pos;
            ClientStreamState {
                period: read_stmt_u64(&anc_raw, 0),
                journal_cnt: read_stmt_u64(&anc_raw, 32),
                cfo_net: read_stmt_i64(&anc_raw, 56),
                cfi_net: read_stmt_i64(&anc_raw, 64),
                cff_net: read_stmt_i64(&anc_raw, 72),
                aux,
                totals,
                assets,
                leases,
                defs: BTreeMap::new(),
                invoices: BTreeMap::new(),
            }
        };

        let ingest_events_and_assert_parity = |st: &mut ClientStreamState, cursor: &mut usize, blk: u64| {
            let all_evs = mock::events();
            for ev in &all_evs[*cursor..] {
                if ev.address != ACC || ev.topics.is_empty() {
                    continue;
                }
                let t0 = ev.topics[0];
                if t0 == EV_JOURNAL_POSTED {
                    let entry_id = read_stmt_u64(&ev.topics[1], 24);
                    assert_eq!(entry_id, st.journal_cnt + 1);
                    st.journal_cnt = entry_id;
                    let meta = ev.topics[3];
                    let cf_cls = meta[2];
                    let line_cnt = meta[3] as usize;
                    let cash_delta = read_stmt_i64(&meta, 24);
                    match cf_cls {
                        1 => st.cfo_net += cash_delta,
                        2 => st.cfi_net += cash_delta,
                        3 => st.cff_net += cash_delta,
                        _ => {}
                    }
                    for l in 0..line_cnt {
                        let b = l * 10;
                        let acc = ev.data[b] as usize;
                        let side = ev.data[b + 1];
                        let amt = read_stmt_u64(&ev.data, b + 2);
                        if side == 0 {
                            st.totals[acc].0 += amt;
                        } else {
                            st.totals[acc].1 += amt;
                        }
                    }
                } else if t0 == EV_SUBLEDGER_UPDATED {
                    let kind = read_stmt_u64(&ev.topics[1], 24);
                    let d = &ev.data;
                    match kind {
                        SUBLEDGER_KIND_FIXED_ASSET => {
                            let id = read_stmt_u64(d, 0);
                            st.assets.insert(
                                id,
                                CapitalAssetRow {
                                    asset_class: d[8],
                                    disposed: d[9] != 0,
                                    cost: read_stmt_u64(d, 16),
                                    residual: read_stmt_u64(d, 24),
                                    useful_life_blocks: read_stmt_u64(d, 32),
                                    acquired_block: read_stmt_u64(d, 40),
                                    posted_depr: read_stmt_u64(d, 48),
                                },
                            );
                        }
                        SUBLEDGER_KIND_LEASE => {
                            let id = read_stmt_u64(d, 0);
                            let mut lessor = [0u8; 20];
                            lessor.copy_from_slice(&d[8..28]);
                            st.leases.insert(
                                id,
                                LeaseRow {
                                    lessor,
                                    status: d[28],
                                    initial_pv: read_stmt_u64(d, 32),
                                    rem_liability: read_stmt_u64(d, 40),
                                    periodic_payment: read_stmt_u64(d, 48),
                                    rate_bps: read_stmt_u64(d, 56),
                                    total_periods: u32_be(d, 64),
                                    paid_periods: u32_be(d, 68),
                                    period_blocks: read_stmt_u64(d, 72),
                                    start_block: read_stmt_u64(d, 80),
                                    posted_amort: read_stmt_u64(d, 88),
                                },
                            );
                        }
                        SUBLEDGER_KIND_DEFERRED_REV => {
                            let id = read_stmt_u64(d, 0);
                            let mut customer = [0u8; 20];
                            customer.copy_from_slice(&d[8..28]);
                            let mut plan_tag = [0u8; 8];
                            plan_tag.copy_from_slice(&d[72..80]);
                            st.defs.insert(
                                id,
                                DeferredContractRow {
                                    customer,
                                    is_related: d[28] != 0,
                                    plan_tag,
                                    total_amount: read_stmt_u64(d, 32),
                                    posted_earned: read_stmt_u64(d, 40),
                                    start_block: read_stmt_u64(d, 56),
                                    duration_blocks: read_stmt_u64(d, 64),
                                },
                            );
                        }
                        SUBLEDGER_KIND_CREDIT_INVOICE => {
                            let id = read_stmt_u64(d, 0);
                            let mut buyer = [0u8; 20];
                            buyer.copy_from_slice(&d[8..28]);
                            st.invoices.insert(
                                id,
                                CreditInvoiceRow {
                                    buyer,
                                    product_id: [0u8; 32],
                                    quantity: 0,
                                    status: d[28],
                                    original_amount: read_stmt_u64(d, 32),
                                    open_amount: read_stmt_u64(d, 40),
                                    issued_block: read_stmt_u64(d, 56),
                                    due_block: read_stmt_u64(d, 64),
                                },
                            );
                        }
                        SUBLEDGER_KIND_AUX_COUNTERS => {
                            for k in 0..7 {
                                st.aux[k] = read_stmt_u64(d, k * 8);
                            }
                        }
                        _ => {}
                    }
                } else if t0 == EV_PERIOD_CLOSED {
                    let _ = ifrs::roll_nominal_accounts_into_retained_earnings(&mut st.totals).unwrap();
                    st.period += 1;
                }
            }
            *cursor = all_evs.len();

            // Compute client-side projection from streamed schedules + live bank balance
            let mut proj = AccrualProjection::default();
            for a in st.assets.values() {
                if !a.disposed {
                    let cum = ifrs::compute_linear_depreciation(a.cost, a.residual, a.useful_life_blocks, a.acquired_block, blk);
                    let delta = cum.saturating_sub(a.posted_depr);
                    if a.asset_class == ifrs::ASSET_CLASS_FINITE_INTANGIBLE {
                        proj.unposted_intang_amort += delta;
                    } else {
                        proj.unposted_ppe_depr += delta;
                    }
                }
            }
            for ls in st.leases.values() {
                if ls.status == 2 {
                    let cum = ifrs::compute_linear_depreciation(
                        ls.initial_pv,
                        0,
                        (ls.total_periods as u64) * ls.period_blocks,
                        ls.start_block,
                        blk,
                    );
                    proj.unposted_rou_amort += cum.saturating_sub(ls.posted_amort);
                }
            }
            for dc in st.defs.values() {
                let cum = ifrs::compute_linear_deferred_earned(dc.total_amount, dc.start_block, dc.duration_blocks, blk);
                let delta = cum.saturating_sub(dc.posted_earned);
                if dc.is_related {
                    proj.unposted_deferred_rev_related += delta;
                } else {
                    proj.unposted_deferred_rev_arms += delta;
                }
            }
            for inv in st.invoices.values() {
                if inv.status == 2 && inv.open_amount > 0 {
                    proj.target_ecl_allowance += ifrs::compute_invoice_ecl_amount(inv.open_amount, inv.due_block, blk);
                }
            }
            let actual_bank = BANK_BALS.with(|b| *b.borrow().get(&TREAS).unwrap_or(&0));
            let booked = st.totals[ACC_CASH as usize].0.saturating_sub(st.totals[ACC_CASH as usize].1);
            if actual_bank > booked {
                proj.unattributed_bank_inflow = actual_bank - booked;
            }
            let compiled = ifrs::compile_statements(&st.totals, &proj);

            // Compare against live on-chain `getFinancialStatements()`!
            let stmt_cd = CallEncoder::<16>::new(const { selector("getFinancialStatements()") });
            let (rc, on_chain) = call_at(ACC, CUSTOMER, blk, stmt_cd.as_slice());
            assert_eq!(rc, 0);
            assert_eq!(st.period, read_stmt_u64(&on_chain, 0));
            assert_eq!(st.journal_cnt, read_stmt_u64(&on_chain, 32));
            assert_eq!(st.cfo_net, read_stmt_i64(&on_chain, 80));
            assert_eq!(st.cfi_net, read_stmt_i64(&on_chain, 88));
            assert_eq!(st.cff_net, read_stmt_i64(&on_chain, 96));
            assert_eq!(compiled.total_assets as i64, read_stmt_i64(&on_chain, 200));
            assert_eq!(compiled.total_liabilities as i64, read_stmt_i64(&on_chain, 224));
            assert_eq!(compiled.total_equity as i64, read_stmt_i64(&on_chain, 232));
            assert_eq!(compiled.net_revenue as i64, read_stmt_i64(&on_chain, 256));
            assert_eq!(compiled.net_income as i64, read_stmt_i64(&on_chain, 280));
            for c in 0..COA_COUNT {
                assert_eq!(
                    compiled.normal_balances[c] as i64,
                    read_stmt_i64(&on_chain, 296 + c * 8),
                    "CoA slot {c} mismatch at block {blk}"
                );
            }
        };
        // EXPLOIT CHECK 4: IAS 24 Related-Party Credit Sale rejected; Related-Party Cash Sale segregated into 4050!
        let rp_inv_cd = CallEncoder::<224>::new(const {
            selector("issueCreditInvoice(address,bytes32,uint64,uint64,uint64,address)")
        })
        .push_address(&FOUNDER_DIR)
        .push_bytes32(&sku_1)
        .push_u64(1)
        .push_u64(2_500)
        .push_u64(100)
        .push_address(&[0u8; 20]);
        let (rc_rp_cr, _) = call_at(ACC, FOUNDER_DIR, 116, rp_inv_cd.as_slice());
        assert_eq!(rc_rp_cr, ERR_IFRS_RELATED_PARTY_CREDIT_BANNED);

        BANK_BALS.with(|b| *b.borrow_mut().get_mut(&TREAS).unwrap() += 2_500);
        let rp_cash_cd = CallEncoder::<192>::new(const {
            selector("bookCashSale(bytes32,address,uint64,uint64,uint64)")
        })
        .push_bytes32(&sku_1)
        .push_address(&FOUNDER_DIR)
        .push_u64(1)
        .push_u64(2_500)
        .push_u64(2_500);
        let (rc_rp_cash, _) = call_at(ACC, PROD_MOD, 116, rp_cash_cd.as_slice());
        assert_eq!(rc_rp_cash, 0);
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 116);

        // 5. Bilateral IFRS 16 Lease: Propose -> non-lessor accept rejected -> lessor accept capitalizes ROU PV!
        let prop_lse_cd = CallEncoder::<224>::new(const {
            selector("proposeLease(address,uint64,uint64,uint64,uint64,address)")
        })
        .push_address(&LESSOR)
        .push_u64(5_000)
        .push_u64(4)
        .push_u64(100)
        .push_u64(200)
        .push_address(&[0u8; 20]);
        let (rc_pl, _) = call_at(ACC, FOUNDER_DIR, 120, prop_lse_cd.as_slice());
        assert_eq!(rc_pl, 0);

        let acc_lse_cd = CallEncoder::<64>::new(const { selector("acceptAndCommenceLease(uint64)") })
            .push_u64(0);
        let (rc_fake_lessor, _) = call_at(ACC, FOUNDER_DIR, 120, acc_lse_cd.as_slice());
        assert_eq!(rc_fake_lessor, ERR_IFRS_COUNTERPARTY_CONSENT_REQUIRED);
        let (rc_real_lessor, _) = call_at(ACC, LESSOR, 120, acc_lse_cd.as_slice());
        assert_eq!(rc_real_lessor, 0);
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 120);

        // 6. Unsolicited `7,777` SGD transfer into `treasuryIdentity` + 60 blocks elapsed -> verify live statement projection!
        BANK_BALS.with(|b| *b.borrow_mut().get_mut(&TREAS).unwrap() += 7_777);
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 170);
        let stmt_cd = CallEncoder::<16>::new(const { selector("getFinancialStatements()") });
        let (rc_st, stmt_raw) = call_at(ACC, CUSTOMER, 170, stmt_cd.as_slice());
        assert_eq!(rc_st, 0);
        assert_eq!(stmt_raw.len(), STATEMENTS_FRAME_BYTES);
        let flags = read_stmt_u64(&stmt_raw, 72);
        assert_eq!(flags & 0b1111, 0b1111); // balanced + custody_clean + virgin + hfs_registry!
        assert_eq!(read_stmt_u64(&stmt_raw, 56), 7_777); // quarantined in 2900 Suspense, NOT revenue!
        assert_eq!(read_stmt_i64(&stmt_raw, 184 + 7 * 8), 25_000); // Arm's-Length Revenue = 25,000
        assert_eq!(read_stmt_i64(&stmt_raw, 184 + 8 * 8), 2_500); // Related-Party Revenue = 2,500
        assert!(read_stmt_u64(&stmt_raw, 152) >= 6_000); // Live unposted depreciation projected!

        // EXPLOIT CHECK 5: Illegal dividend exceeding realized profit rejected!
        let bad_div_cd = CallEncoder::<128>::new(const {
            selector("payDividend(address,uint64,address)")
        })
        .push_address(&FOUNDER_DIR)
        .push_u64(50_000)
        .push_address(&[0u8; 20]);
        let (rc_bad_div, _) = call_at(ACC, FOUNDER_DIR, 170, bad_div_cd.as_slice());
        assert_eq!(rc_bad_div, ERR_IFRS_INSUFFICIENT_REALIZED_PROFIT);

        // Legal dividend within realized profit succeeds and disburses cash!
        let ok_div_cd = CallEncoder::<128>::new(const {
            selector("payDividend(address,uint64,address)")
        })
        .push_address(&FOUNDER_DIR)
        .push_u64(5_000)
        .push_address(&[0u8; 20]);
        let (rc_ok_div, _) = call_at(ACC, FOUNDER_DIR, 170, ok_div_cd.as_slice());
        assert_eq!(rc_ok_div, 0);
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 170);

        // Close Fiscal Period #1 -> Period #2
        let close_cd = CallEncoder::<64>::new(const { selector("closeFiscalPeriod(address)") })
            .push_address(&[0u8; 20]);
        let (rc_close, close_ret) = call_at(ACC, FOUNDER_DIR, 180, close_cd.as_slice());
        assert_eq!(rc_close, 0);
        assert_eq!(u64::from_be_bytes(close_ret[24..32].try_into().unwrap()), 2);
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 180);

        // 7. 3-Stage Defense Service Contract (`DEF-TAC-MESH-MOD`: 180k/mo * 12m = 2,160,000, month_blocks = 32):
        let mut def_tag = [0u8; 32];
        def_tag[..16].copy_from_slice(b"DEF-TAC-MESH-MOD");
        // Insider / related-party backlog rejected (`IAS 24`)!
        let bad_svc_cd = CallEncoder::<224>::new(const {
            selector("proposeServiceContract(address,bytes32,uint64,uint64,uint64,address)")
        })
        .push_address(&FOUNDER_DIR)
        .push_bytes32(&def_tag)
        .push_u64(180_000)
        .push_u64(12)
        .push_u64(32)
        .push_address(&[0u8; 20]);
        let (rc_bad_svc, _) = call_at(ACC, FOUNDER_DIR, 185, bad_svc_cd.as_slice());
        assert_eq!(rc_bad_svc, ERR_IFRS_RELATED_PARTY_CREDIT_BANNED);

        // Stage 1A: Board proposes Defense contract to arm's-length CUSTOMER
        let prop_svc_cd = CallEncoder::<224>::new(const {
            selector("proposeServiceContract(address,bytes32,uint64,uint64,uint64,address)")
        })
        .push_address(&CUSTOMER)
        .push_bytes32(&def_tag)
        .push_u64(180_000)
        .push_u64(12)
        .push_u64(32)
        .push_address(&[0u8; 20]);
        let (rc_prop_svc, prop_svc_ret) = call_at(ACC, FOUNDER_DIR, 185, prop_svc_cd.as_slice());
        assert_eq!(rc_prop_svc, 0);
        let svc_id = u64::from_be_bytes(prop_svc_ret[24..32].try_into().unwrap());
        assert_eq!(svc_id, 0);

        // Stage 1B: Non-client co-sign rejected; Client co-sign books +2,160,000 into 1800 Future AR!
        let cosign_cd =
            CallEncoder::<64>::new(const { selector("coSignServiceContract(uint64)") })
                .push_u64(svc_id);
        let (rc_fake_cosign, _) = call_at(ACC, FOUNDER_DIR, 185, cosign_cd.as_slice());
        assert_eq!(rc_fake_cosign, ERR_IFRS_COUNTERPARTY_CONSENT_REQUIRED);
        let (rc_cosign, _) = call_at(ACC, CUSTOMER, 185, cosign_cd.as_slice());
        assert_eq!(rc_cosign, 0);
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 185);
        assert_eq!(
            client.totals[ifrs::ACC_FUTURE_CONTRACT_RECEIVABLES as usize].0
                - client.totals[ifrs::ACC_FUTURE_CONTRACT_RECEIVABLES as usize].1,
            2_160_000
        );

        // Stage 2: Premature billing at block 200 (< 185 + 32 = 217) rejected; billing at block 218 creates Current AR invoice!
        let bill_cd =
            CallEncoder::<64>::new(const { selector("billServiceContractMonth(uint64)") })
                .push_u64(svc_id);
        let (rc_early_bill, _) = call_at(ACC, FOUNDER_DIR, 200, bill_cd.as_slice());
        assert_eq!(rc_early_bill, ERR_IFRS_NOTHING_TO_POST);
        let (rc_bill, bill_ret) = call_at(ACC, FOUNDER_DIR, 218, bill_cd.as_slice());
        assert_eq!(rc_bill, 0);
        let inv_id = u64::from_be_bytes(bill_ret[24..32].try_into().unwrap());
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 218);
        assert_eq!(
            client.totals[ifrs::ACC_FUTURE_CONTRACT_RECEIVABLES as usize].0
                - client.totals[ifrs::ACC_FUTURE_CONTRACT_RECEIVABLES as usize].1,
            1_980_000
        );
        assert_eq!(
            client.totals[ifrs::ACC_TRADE_RECEIVABLES as usize].0
                - client.totals[ifrs::ACC_TRADE_RECEIVABLES as usize].1,
            180_000
        );

        // Verify `Q32.32` Multi-Stage IFRS 9 Markov ECL (`host_matmul_q32`) over the live 180,000 AR!
        let ecl1_cd =
            CallEncoder::<64>::new(const { selector("computeIfrs9MarkovEcl(uint64)") }).push_u64(1);
        let (rc_e1, raw_e1) = call_at(ACC, CUSTOMER, 218, ecl1_cd.as_slice());
        assert_eq!(rc_e1, 0);
        let ecl6_cd =
            CallEncoder::<64>::new(const { selector("computeIfrs9MarkovEcl(uint64)") }).push_u64(6);
        let (rc_e6, raw_e6) = call_at(ACC, CUSTOMER, 218, ecl6_cd.as_slice());
        assert_eq!(rc_e6, 0);
        assert_eq!(read_stmt_u64(&raw_e1, 24), 180_000); // Stage 1 current exposure
        let markov_h1 = read_stmt_u64(&raw_e1, 5 * 32 + 24);
        let markov_h6 = read_stmt_u64(&raw_e6, 5 * 32 + 24);
        assert!(markov_h1 > 2_500 && markov_h6 > markov_h1);

        // Stage 3: Bank oracle settles 180,000 SGD into Virgin Treasury -> Current AR becomes Current Cash + CFO!
        BANK_BALS.with(|b| *b.borrow_mut().get_mut(&TREAS).unwrap() += 180_000);
        let settle_cd = CallEncoder::<96>::new(const {
            selector("settleCreditInvoice(uint64,uint64)")
        })
        .push_u64(inv_id)
        .push_u64(180_000);
        let (rc_settle, _) = call_at(ACC, CUSTOMER, 222, settle_cd.as_slice());
        assert_eq!(rc_settle, 0);
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 222);
        assert_eq!(
            client.totals[ifrs::ACC_TRADE_RECEIVABLES as usize].0
                - client.totals[ifrs::ACC_TRADE_RECEIVABLES as usize].1,
            0
        );

        // 8. Anti-Salami-Slicing TinyML Treasury Guard + CFO Hardware Passkey 2FA Unlock!
        const CFO_PK_SEED: [u8; 32] = [0x77; 32];
        mock::register_hps_with_code_hash(FOUNDER_DIR, [0xD1; 32], |raw| {
            let Some((sel, args)) = CalldataReader::parse(raw) else {
                return -1;
            };
            if sel == const { selector("verifyPasskeyAssertion(uint64,bytes32,bytes,bytes,bytes)") }
            {
                let chal = args.bytes32(1).unwrap();
                let auth_d = args.dynamic_bytes(2).unwrap();
                let c_json = args.dynamic_bytes(3).unwrap();
                let sig = args.dynamic_bytes(4).unwrap();
                if auth_d.len() < 37 || (auth_d[32] & 0x05) != 0x05 || sig.len() != 64 {
                    ret::write_bool(false);
                    return 0;
                }
                let (pk64, _) =
                    hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(
                        &CFO_PK_SEED,
                        b"init",
                    )
                    .unwrap();
                // Verify `auth_d || sha256(c_json)` AND challenge bytes embedded in `c_json`
                let ch = hps_sdk::crypto::sha256(c_json);
                let mut msg = Vec::from(auth_d);
                msg.extend_from_slice(&ch);
                let mut s64 = [0u8; 64];
                s64.copy_from_slice(sig);
                let ok = c_json.windows(32).any(|w| w == chal)
                    && hps_sdk::crypto::verify_p256_sha256(&pk64, &msg, &s64);
                ret::write_bool(ok);
                return 0;
            }
            -2
        });

        // Arm Treasury Guard (`burst_budget = 6_000`, `daily_cap = 20_000`)
        let cfg_tg_cd = CallEncoder::<128>::new(const {
            selector("configureTreasuryGuard(uint64,uint64,address)")
        })
        .push_u64(6_000)
        .push_u64(20_000)
        .push_address(&[0u8; 20]);
        let (rc_cfg_tg, _) = call_at(ACC, FOUNDER_DIR, 500, cfg_tg_cd.as_slice());
        assert_eq!(rc_cfg_tg, 0);

        // Stranger griefing attempt MUST revert (`ERR_MISSING_ROLE`) without locking treasury!
        let grief_cd = CallEncoder::<224>::new(const {
            selector("payOperatingExpense(address,uint64,uint64,bool,bytes32,address)")
        })
        .push_address(&SUPPLIER)
        .push_u64(OPEX_GENERAL_ADMIN as u64)
        .push_u64(50_000)
        .push_u64(1)
        .push_bytes32(&[0x11; 32])
        .push_address(&[0u8; 20]);
        let (rc_grief, _) = call_at(ACC, CUSTOMER, 501, grief_cd.as_slice());
        assert_eq!(rc_grief, ERR_MISSING_ROLE);

        // Salami-slice #1 (`2,500`) & #2 (`2,500`) succeed; #3 (`2,500` -> `7,500 > 6,000`) trips circuit breaker!
        let slice_cd = CallEncoder::<224>::new(const {
            selector("payOperatingExpense(address,uint64,uint64,bool,bytes32,address)")
        })
        .push_address(&SUPPLIER)
        .push_u64(OPEX_GENERAL_ADMIN as u64)
        .push_u64(2_500)
        .push_u64(1)
        .push_bytes32(&[0x22; 32])
        .push_address(&[0u8; 20]);
        let (rc_s1, ret_s1) = call_at(ACC, FOUNDER_DIR, 502, slice_cd.as_slice());
        assert_eq!(rc_s1, 0);
        assert!(read_stmt_u64(&ret_s1, 24) > 0);
        let (rc_s2, ret_s2) = call_at(ACC, FOUNDER_DIR, 503, slice_cd.as_slice());
        assert_eq!(rc_s2, 0);
        assert!(read_stmt_u64(&ret_s2, 24) > 0);
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 503);

        let j_before_trip = client.journal_cnt;
        let bank_before_trip = BANK_BALS.with(|b| *b.borrow().get(&TREAS).unwrap());
        let (rc_s3, ret_s3) = call_at(ACC, FOUNDER_DIR, 504, slice_cd.as_slice());
        assert_eq!(rc_s3, 0);
        assert_eq!(read_stmt_u64(&ret_s3, 24), 0); // j_id == 0 sentinel: blocked cleanly!
        assert_eq!(BANK_BALS.with(|b| *b.borrow().get(&TREAS).unwrap()), bank_before_trip);
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 504);
        assert_eq!(client.journal_cnt, j_before_trip); // Zero ghost IFRS journal booked!

        // Even 300 blocks later (`blk = 810`), `TREASURY_LOCKED == 1` stays permanently committed!
        let (_, tg_raw) = call_at(
            ACC,
            CUSTOMER,
            810,
            CallEncoder::<16>::new(const { selector("getTreasuryGuardState()") }).as_slice(),
        );
        assert_eq!(read_stmt_u64(&tg_raw, 32 + 24), 1); // locked == 1!

        // Cross-contract `ProductLedger.bookSalesReturnFromModule` also reverts with `ERR_TREASURY_CIRCUIT_LOCKED`!
        let ret_mod_cd = CallEncoder::<160>::new(const {
            selector("bookSalesReturnFromModule(bytes32,address,uint64,uint64)")
        })
        .push_bytes32(&sku_1)
        .push_address(&CUSTOMER)
        .push_u64(1)
        .push_u64(500);
        let (rc_ret_locked, _) = call_at(ACC, PROD_MOD, 810, ret_mod_cd.as_slice());
        assert_eq!(rc_ret_locked, ERR_TREASURY_CIRCUIT_LOCKED);

        // Unlock via CFO/Director hardware `NIST P-256` Passkey (`UV = 1`)
        let chain_id = context::chain_id();
        let mut unl_pre = [0u8; 85];
        unl_pre[0..21].copy_from_slice(b"SLX_TREASURY_UNLOCK_1");
        unl_pre[21..37].copy_from_slice(&chain_id);
        unl_pre[37..57].copy_from_slice(&ACC);
        unl_pre[57..65].copy_from_slice(&0u64.to_be_bytes()); // unlock_nonce = 0
        unl_pre[65..85].copy_from_slice(&FOUNDER_DIR);
        let unl_chal = hps_sdk::crypto::sha256(&unl_pre);

        let mut ad = [0u8; 37];
        ad[32] = 0x05; // UP | UV
        let mut cjson = b"{\"chal\":\"".to_vec();
        cjson.extend_from_slice(&unl_chal);
        cjson.extend_from_slice(b"\"}");
        let ch_hash = hps_sdk::crypto::sha256(&cjson);
        let mut signed = Vec::from(&ad[..]);
        signed.extend_from_slice(&ch_hash);
        let (_, valid_sig) = hps_sdk::pq::slx_crypto::host_kernels::p256_keygen_and_sign_sha256(
            &CFO_PK_SEED,
            &signed,
        )
        .unwrap();

        let push_dyn = |dst: &mut Vec<u8>, bytes: &[u8]| {
            let mut lw = [0u8; 32];
            lw[24..32].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
            dst.extend_from_slice(&lw);
            dst.extend_from_slice(bytes);
            dst.resize(dst.len() + (32 - bytes.len() % 32) % 32, 0);
        };
        let build_unlock = |sig: &[u8]| -> Vec<u8> {
            let mut cd = Vec::from(&selector(
                "unlockTreasuryWithPasskey(address,uint64,bytes,bytes,bytes)",
            )[..]);
            let mut h = Vec::new();
            let mut t = Vec::new();
            let mut wf = [0u8; 32];
            wf[12..32].copy_from_slice(&FOUNDER_DIR);
            h.extend_from_slice(&wf);
            h.extend_from_slice(&[0u8; 32]); // slot 0
            for d in [&ad[..], &cjson[..], sig] {
                let mut off = [0u8; 32];
                off[24..32].copy_from_slice(&(5 * 32 + t.len() as u64).to_be_bytes());
                h.extend_from_slice(&off);
                push_dyn(&mut t, d);
            }
            cd.extend_from_slice(&h);
            cd.extend_from_slice(&t);
            cd
        };

        // Forged signature MUST fail (`ERR_INVALID_PASSKEY_STEPUP`)
        let (rc_bad_unl, _) = call_at(ACC, CUSTOMER, 811, &build_unlock(&[0x11u8; 64]));
        assert_eq!(rc_bad_unl, ERR_INVALID_PASSKEY_STEPUP);

        // Genuine hardware Passkey signature unlocks circuit breaker & allows legitimate payment!
        let (rc_ok_unl, _) = call_at(ACC, CUSTOMER, 812, &build_unlock(&valid_sig));
        assert_eq!(rc_ok_unl, 0);
        let (rc_after, ret_after) = call_at(ACC, FOUNDER_DIR, 813, slice_cd.as_slice());
        assert_eq!(rc_after, 0);
        assert!(read_stmt_u64(&ret_after, 24) > 0);
        ingest_events_and_assert_parity(&mut client, &mut ev_cursor, 813);
    }
}
