//! Cross-Asset Flash Loan Verification Engine for Compliance-Gated Tokens.
//!
//! Enables uncollateralized single-transaction flash loans for tokenized RWAs
//! while enforcing:
//! 1. **Dual-Step Compliance Verification**: Verifies that `receiver_contract`
//!    satisfies the on-chain compliance allowlist (`is_allowed`) BOTH prior to
//!    loan disbursement and upon callback return (preventing mid-loan
//!    compliance revocation or unauthorized flash receiver state transitions).
//! 2. **Reentrancy Protection**: Enforces a strict non-reentrant execution lock
//!    covering all cross-contract call sites so nested calls cannot manipulate balances.
//! 3. **Atomic Payback + Premium Fee Enforcement**: Verifies that the vault's
//!    token balance after `on_flash_loan` is at least `pre_balance + fee`
//!    (default `9` bps = `0.09%`), reverting the entire Soroban transaction
//!    frame if principal + premium are not repaid in full.
//! 4. **Multi-Hop Atomic Swaps**: Arbitrage path allowing borrowing asset A,
//!    routing A -> B -> C across two AMM pools, repaying in asset C, with oracle
//!    spot price verification ensuring non-negative net value after slippage.
//! 5. **Fee Tier System & Redistribution**: 0.09% base fee, 0.05% for governance
//!    token holders, 0% waived for whitelisted liquidators. Fees are distributed:
//!    60% LP reserve, 30% governance treasury, 10% protocol insurance.
//! 6. **Multi-Borrower Batch Flash Loans**: `flash_loan_batch` disburses several
//!    distinct assets in one atomic frame. The receiver is checked against the
//!    compliance contract of *every* borrowed token both before disbursement
//!    and after the `on_flash_loan_batch` callback, and each asset must be
//!    repaid with its premium or the whole batch reverts.
//! 7. **Risk-Adjusted Utilization Fee Curve**: once a loan would draw more than
//!    the configured kink share of an asset's vault liquidity, a linear risk
//!    premium is added on top of the borrower's tier fee, rising to
//!    `max_premium_bps` at 100% utilization. This prices the loss of LP
//!    redemption liquidity into the loan.
//! 8. **Telemetry**: every loan leg emits a `FlashArbitrageTelemetry` event with
//!    the pattern (`single`, `batch`, `multi_hop`), utilization and fee
//!    breakdown, for flash-loan pattern tracking by the indexer.
#![no_std]

use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    panic_with_error, Address, Bytes, Env, IntoVal, Symbol, Val, Vec,
};

/// Basis points denominator (`10_000` = 100%).
pub const BPS_SCALE: i128 = 10_000;

/// Default flash loan fee in basis points (`9` bps = 0.09%).
pub const DEFAULT_FEE_BPS: u32 = 9;

/// Discounted fee for governance token holders (`5` bps = 0.05%).
pub const GOVERNANCE_FEE_BPS: u32 = 5;

/// Default utilization kink (`8_000` bps = 80% of vault liquidity) above which
/// the risk premium starts to apply.
pub const DEFAULT_KINK_UTILIZATION_BPS: u32 = 8_000;

/// Default risk premium reached at 100% utilization (`91` bps, so a standard
/// borrower pays at most `9 + 91 = 100` bps = 1%).
pub const DEFAULT_MAX_PREMIUM_BPS: u32 = 91;

/// Maximum number of distinct assets in one `flash_loan_batch` call. Bounds the
/// number of cross-contract calls (balance, compliance, transfer) per frame.
pub const MAX_BATCH_ASSETS: u32 = 8;

#[contractclient(name = "TokenClient")]
pub trait TokenInterface {
    fn transfer(env: Env, from: Address, to: Address, amount: i128);
    fn balance(env: Env, id: Address) -> i128;
}

#[contractclient(name = "ComplianceClient")]
pub trait ComplianceInterface {
    fn is_allowed(env: Env, address: Address) -> bool;
}

#[contractclient(name = "OracleClient")]
pub trait OracleInterface {
    fn get_price(env: Env, asset: Address) -> i128;
}

#[contractclient(name = "AmmPoolClient")]
pub trait AmmPoolInterface {
    fn swap(
        env: Env,
        to: Address,
        zero_for_one: bool,
        amount_specified: i128,
        sqrt_price_limit: u128,
        max_ticks_crossed: u32,
    ) -> i128;
}

#[contractclient(name = "FlashLoanReceiverClient")]
pub trait FlashLoanReceiverInterface {
    fn on_flash_loan(
        env: Env,
        initiator: Address,
        token_address: Address,
        amount: i128,
        fee: i128,
        data: Bytes,
    );
}

#[contractclient(name = "FlashLoanBatchReceiverClient")]
pub trait FlashLoanBatchReceiverInterface {
    /// Called once per batch after every asset has been disbursed. The
    /// receiver must transfer `amounts[i] + fees[i]` of `assets[i]` back to
    /// the engine for every `i` before returning.
    fn on_flash_loan_batch(
        env: Env,
        initiator: Address,
        assets: Vec<Address>,
        amounts: Vec<i128>,
        fees: Vec<i128>,
        data: Bytes,
    );
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum FlashLoanError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    InvalidAmount = 4,
    InvalidFeeRate = 5,
    InsufficientLiquidity = 6,
    BorrowerNotCompliant = 7,
    ReturnStepNotCompliant = 8,
    ReentrancyDetected = 9,
    FlashLoanNotRepaid = 10,
    Overflow = 11,
    NegativeNetArbitrageValue = 12,
    SlippageExceeded = 13,
    InvalidOraclePrice = 14,
    InvalidBatch = 15,
    DuplicateBatchAsset = 16,
    InvalidFeeCurve = 17,
}

/// Utilization-dependent risk premium. With `u` the share of an asset's vault
/// balance a loan draws (in bps), the premium is `0` for `u <= kink` and
/// `ceil(max_premium_bps * (u - kink) / (10_000 - kink))` above it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[contracttype]
pub struct UtilizationFeeCurve {
    pub kink_utilization_bps: u32,
    pub max_premium_bps: u32,
}

/// Fee breakdown for a prospective loan.
#[derive(Clone, Debug, Eq, PartialEq)]
#[contracttype]
pub struct FeeQuote {
    /// Borrower's tier fee (0 / 5 / base bps).
    pub base_fee_bps: u32,
    /// Utilization risk premium on top of the tier fee.
    pub premium_bps: u32,
    /// `min(base_fee_bps + premium_bps, 10_000)`.
    pub effective_fee_bps: u32,
    /// Share of the vault's balance the loan draws, in bps (rounded up).
    pub utilization_bps: u32,
    /// Fee in token units at `effective_fee_bps` (rounded up).
    pub fee: i128,
}

#[derive(Clone)]
#[contracttype]
enum DataKey {
    Admin,
    ComplianceContract,
    Treasury,
    InsurancePool,
    GovernanceToken,
    FeeBps,
    ReentrancyGuard,
    TotalFeesCollected(Address),
    LiquidatorWhitelisted(Address),
    FeeCurve,
    TokenCompliance(Address),
}

#[contractevent]
pub struct FlashLoanExecuted {
    #[topic]
    pub receiver_contract: Address,
    #[topic]
    pub token_address: Address,
    pub amount: i128,
    pub fee: i128,
}

#[contractevent]
pub struct ArbitrageExecuted {
    #[topic]
    pub borrower: Address,
    pub asset_in: Address,
    pub asset_out: Address,
    pub amount_in: i128,
    pub amount_out: i128,
    pub fee_collected: i128,
}

/// Per-leg flash-loan telemetry for indexer pattern tracking.
///
/// `pattern` is `single`, `batch` or `multi_hop`. For a batch, `batch_size` is
/// the number of assets and `leg_index` this asset's position; single loans
/// report `1` / `0`. `pre_balance` / `post_balance` are the engine's balances
/// of `token_address` before disbursement and after repayment (before fee
/// redistribution).
#[contractevent]
pub struct FlashArbitrageTelemetry {
    #[topic]
    pub receiver: Address,
    #[topic]
    pub token_address: Address,
    pub pattern: Symbol,
    pub batch_size: u32,
    pub leg_index: u32,
    pub amount: i128,
    pub fee: i128,
    pub base_fee_bps: u32,
    pub effective_fee_bps: u32,
    pub utilization_bps: u32,
    pub pre_balance: i128,
    pub post_balance: i128,
    pub ledger: u32,
}

#[contractevent]
pub struct FeeCurveUpdated {
    pub kink_utilization_bps: u32,
    pub max_premium_bps: u32,
}

#[contractevent]
pub struct FeeDistributed {
    #[topic]
    pub token_address: Address,
    pub lp_share: i128,
    pub treasury_share: i128,
    pub insurance_share: i128,
}

#[contract]
pub struct FlashLoanEngine;

#[contractimpl]
impl FlashLoanEngine {
    /// Initialize the flash loan engine with its admin, compliance registry
    /// contract, and protocol fee treasury.
    pub fn initialize(env: Env, admin: Address, compliance_contract: Address, treasury: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, FlashLoanError::AlreadyInitialized);
        }
        admin.require_auth();

        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&DataKey::ComplianceContract, &compliance_contract);
        env.storage().instance().set(&DataKey::Treasury, &treasury);
        env.storage()
            .instance()
            .set(&DataKey::FeeBps, &DEFAULT_FEE_BPS);
        env.storage()
            .instance()
            .set(&DataKey::ReentrancyGuard, &false);
    }

    /// Set protocol insurance pool address for fee redistribution.
    pub fn set_insurance_pool(env: Env, admin: Address, insurance_pool: Address) {
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .set(&DataKey::InsurancePool, &insurance_pool);
    }

    /// Set governance token contract address for discounted fee tier verification.
    pub fn set_governance_token(env: Env, admin: Address, gov_token: Address) {
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .set(&DataKey::GovernanceToken, &gov_token);
    }

    /// Whitelist or remove liquidator address for fee waiver.
    pub fn set_liquidator_whitelist(env: Env, admin: Address, liquidator: Address, allowed: bool) {
        Self::require_admin(&env, &admin);
        if allowed {
            env.storage()
                .persistent()
                .set(&DataKey::LiquidatorWhitelisted(liquidator), &true);
        } else {
            env.storage()
                .persistent()
                .remove(&DataKey::LiquidatorWhitelisted(liquidator));
        }
    }

    /// Update the flash-loan premium fee in basis points (e.g., `9` = 0.09%).
    pub fn set_fee_bps(env: Env, admin: Address, fee_bps: u32) {
        Self::require_admin(&env, &admin);
        if fee_bps > BPS_SCALE as u32 {
            panic_with_error!(env, FlashLoanError::InvalidFeeRate);
        }
        env.storage().instance().set(&DataKey::FeeBps, &fee_bps);
    }

    /// Configure the utilization risk-premium curve. `kink_utilization_bps`
    /// must be below `10_000` and `max_premium_bps` at most `10_000`.
    pub fn set_fee_curve(
        env: Env,
        admin: Address,
        kink_utilization_bps: u32,
        max_premium_bps: u32,
    ) {
        Self::require_admin(&env, &admin);
        if kink_utilization_bps >= BPS_SCALE as u32 || max_premium_bps > BPS_SCALE as u32 {
            panic_with_error!(env, FlashLoanError::InvalidFeeCurve);
        }
        let curve = UtilizationFeeCurve {
            kink_utilization_bps,
            max_premium_bps,
        };
        env.storage().instance().set(&DataKey::FeeCurve, &curve);
        FeeCurveUpdated {
            kink_utilization_bps,
            max_premium_bps,
        }
        .publish(&env);
    }

    /// Current utilization risk-premium curve.
    pub fn fee_curve(env: Env) -> UtilizationFeeCurve {
        env.storage()
            .instance()
            .get(&DataKey::FeeCurve)
            .unwrap_or(UtilizationFeeCurve {
                kink_utilization_bps: DEFAULT_KINK_UTILIZATION_BPS,
                max_premium_bps: DEFAULT_MAX_PREMIUM_BPS,
            })
    }

    /// Bind `token` to its own compliance contract. Loans of `token` then check
    /// the receiver against that contract instead of the engine-wide one.
    pub fn set_token_compliance(env: Env, admin: Address, token: Address, compliance: Address) {
        Self::require_admin(&env, &admin);
        env.storage()
            .persistent()
            .set(&DataKey::TokenCompliance(token), &compliance);
    }

    /// Remove a per-token compliance binding (falls back to the engine-wide one).
    pub fn clear_token_compliance(env: Env, admin: Address, token: Address) {
        Self::require_admin(&env, &admin);
        env.storage()
            .persistent()
            .remove(&DataKey::TokenCompliance(token));
    }

    /// Compliance contract that gates loans of `token`.
    pub fn token_compliance(env: Env, token: Address) -> Address {
        Self::compliance_for(&env, &token)
    }

    /// Utilization risk premium in bps for a loan drawing `utilization_bps` of
    /// an asset's vault liquidity.
    pub fn utilization_premium_bps(env: Env, utilization_bps: u32) -> u32 {
        let curve = Self::fee_curve(env);
        let kink = curve.kink_utilization_bps;
        if utilization_bps <= kink || curve.max_premium_bps == 0 {
            return 0;
        }
        let excess = utilization_bps.min(BPS_SCALE as u32) - kink;
        let span = BPS_SCALE as u32 - kink;
        // u32 * u32 fits in u64; ceil-divide so premium never rounds to zero
        // once utilization crosses the kink.
        let num = curve.max_premium_bps as u64 * excess as u64;
        num.div_ceil(span as u64) as u32
    }

    /// Quote the fee for `borrower` drawing `amount` of `token_address` from
    /// the engine's current liquidity.
    pub fn quote_fee(
        env: Env,
        borrower: Address,
        token_address: Address,
        amount: i128,
    ) -> FeeQuote {
        if amount <= 0 {
            panic_with_error!(env, FlashLoanError::InvalidAmount);
        }
        let pre_balance =
            TokenClient::new(&env, &token_address).balance(&env.current_contract_address());
        if pre_balance < amount {
            panic_with_error!(env, FlashLoanError::InsufficientLiquidity);
        }
        Self::quote_with_balance(&env, &borrower, amount, pre_balance)
    }

    /// Determine dynamic fee basis points for a borrower address based on fee tiers:
    /// - Whitelisted liquidator: 0 bps (0.00%)
    /// - Governance token holder: 5 bps (0.05%)
    /// - Standard: base fee (default 9 bps = 0.09%)
    pub fn get_borrower_fee_bps(env: Env, borrower: Address) -> u32 {
        if env
            .storage()
            .persistent()
            .has(&DataKey::LiquidatorWhitelisted(borrower.clone()))
        {
            return 0;
        }
        if let Some(gov_token) = env
            .storage()
            .instance()
            .get::<_, Address>(&DataKey::GovernanceToken)
        {
            let bal = TokenClient::new(&env, &gov_token).balance(&borrower);
            if bal > 0 {
                return GOVERNANCE_FEE_BPS;
            }
        }
        Self::fee_bps(env)
    }

    /// Execute an atomic, compliance-gated flash loan of `amount` units of
    /// `token_address` to `receiver_contract`.
    pub fn flash_loan(
        env: Env,
        receiver_contract: Address,
        token_address: Address,
        amount: i128,
        data: Bytes,
    ) -> i128 {
        Self::require_initialized(&env);
        receiver_contract.require_auth();

        if amount <= 0 {
            panic_with_error!(env, FlashLoanError::InvalidAmount);
        }

        Self::acquire_reentrancy_guard(&env);

        // Step 1: Pre-disbursement compliance check against the token's
        // compliance contract.
        if !Self::check_token_compliance(&env, &token_address, &receiver_contract) {
            panic_with_error!(env, FlashLoanError::BorrowerNotCompliant);
        }

        let vault_address = env.current_contract_address();
        let token_client = TokenClient::new(&env, &token_address);
        let pre_balance = token_client.balance(&vault_address);
        if pre_balance < amount {
            panic_with_error!(env, FlashLoanError::InsufficientLiquidity);
        }

        let quote = Self::quote_with_balance(&env, &receiver_contract, amount, pre_balance);
        let fee = quote.fee;

        // Step 2: Disburse flash loan principal to the receiver contract.
        Self::transfer_from_vault(&env, &token_address, &receiver_contract, amount);

        // Step 3: Invoke callback on the receiver contract.
        let callback_args: Vec<Val> = (
            receiver_contract.clone(),
            token_address.clone(),
            amount,
            fee,
            data,
        )
            .into_val(&env);
        let _: Val = env.invoke_contract(
            &receiver_contract,
            &Symbol::new(&env, "on_flash_loan"),
            callback_args,
        );

        // Step 4: Post-callback (returning step) compliance verification.
        if !Self::check_token_compliance(&env, &token_address, &receiver_contract) {
            panic_with_error!(env, FlashLoanError::ReturnStepNotCompliant);
        }

        // Step 5: Verify atomic payback of principal + fee.
        let post_balance = token_client.balance(&vault_address);
        let required_balance = pre_balance
            .checked_add(fee)
            .unwrap_or_else(|| panic_with_error!(env, FlashLoanError::Overflow));
        if post_balance < required_balance {
            panic_with_error!(env, FlashLoanError::FlashLoanNotRepaid);
        }

        // Step 6: Distribute fees (60% LP, 30% Treasury, 10% Insurance).
        Self::distribute_fee(&env, &token_address, fee);

        Self::release_reentrancy_guard(&env);

        Self::publish_telemetry(
            &env,
            &receiver_contract,
            &token_address,
            "single",
            1,
            0,
            amount,
            &quote,
            pre_balance,
            post_balance,
        );

        FlashLoanExecuted {
            receiver_contract,
            token_address,
            amount,
            fee,
        }
        .publish(&env);

        fee
    }

    /// Atomic multi-asset flash loan: disburse `amounts[i]` of `assets[i]` to
    /// `receiver_contract`, invoke `on_flash_loan_batch` once, then require
    /// every asset to be repaid with its premium. Any failure (compliance,
    /// liquidity, partial repayment, reentrancy) reverts the whole batch.
    ///
    /// Returns the fee charged for each asset, in input order.
    pub fn flash_loan_batch(
        env: Env,
        assets: Vec<Address>,
        amounts: Vec<i128>,
        receiver_contract: Address,
        data: Bytes,
    ) -> Vec<i128> {
        Self::require_initialized(&env);
        receiver_contract.require_auth();

        let size = assets.len();
        if size == 0 || size > MAX_BATCH_ASSETS || amounts.len() != size {
            panic_with_error!(env, FlashLoanError::InvalidBatch);
        }
        for i in 0..size {
            if amounts.get_unchecked(i) <= 0 {
                panic_with_error!(env, FlashLoanError::InvalidAmount);
            }
            let asset = assets.get_unchecked(i);
            for j in (i + 1)..size {
                if assets.get_unchecked(j) == asset {
                    panic_with_error!(env, FlashLoanError::DuplicateBatchAsset);
                }
            }
        }

        Self::acquire_reentrancy_guard(&env);

        // Step 1: Pre-disbursement compliance check across every borrowed token.
        for asset in assets.iter() {
            if !Self::check_token_compliance(&env, &asset, &receiver_contract) {
                panic_with_error!(env, FlashLoanError::BorrowerNotCompliant);
            }
        }

        // Step 2: Snapshot liquidity and price every leg before any transfer,
        // so one leg's disbursement cannot change another leg's utilization.
        let vault_address = env.current_contract_address();
        let mut pre_balances: Vec<i128> = Vec::new(&env);
        let mut quotes: Vec<FeeQuote> = Vec::new(&env);
        let mut fees: Vec<i128> = Vec::new(&env);
        for i in 0..size {
            let asset = assets.get_unchecked(i);
            let amount = amounts.get_unchecked(i);
            let pre_balance = TokenClient::new(&env, &asset).balance(&vault_address);
            if pre_balance < amount {
                panic_with_error!(env, FlashLoanError::InsufficientLiquidity);
            }
            let quote = Self::quote_with_balance(&env, &receiver_contract, amount, pre_balance);
            fees.push_back(quote.fee);
            quotes.push_back(quote);
            pre_balances.push_back(pre_balance);
        }

        // Step 3: Disburse every leg.
        for i in 0..size {
            Self::transfer_from_vault(
                &env,
                &assets.get_unchecked(i),
                &receiver_contract,
                amounts.get_unchecked(i),
            );
        }

        // Step 4: Single batch callback.
        let callback_args: Vec<Val> = (
            receiver_contract.clone(),
            assets.clone(),
            amounts.clone(),
            fees.clone(),
            data,
        )
            .into_val(&env);
        let _: Val = env.invoke_contract(
            &receiver_contract,
            &Symbol::new(&env, "on_flash_loan_batch"),
            callback_args,
        );

        // Step 5: Return-step compliance across every borrowed token.
        for asset in assets.iter() {
            if !Self::check_token_compliance(&env, &asset, &receiver_contract) {
                panic_with_error!(env, FlashLoanError::ReturnStepNotCompliant);
            }
        }

        // Step 6: Every leg must be repaid in full; one short leg reverts all.
        let mut post_balances: Vec<i128> = Vec::new(&env);
        for i in 0..size {
            let asset = assets.get_unchecked(i);
            let post_balance = TokenClient::new(&env, &asset).balance(&vault_address);
            let required = pre_balances
                .get_unchecked(i)
                .checked_add(fees.get_unchecked(i))
                .unwrap_or_else(|| panic_with_error!(env, FlashLoanError::Overflow));
            if post_balance < required {
                panic_with_error!(env, FlashLoanError::FlashLoanNotRepaid);
            }
            post_balances.push_back(post_balance);
        }

        // Step 7: Distribute fees per asset.
        for i in 0..size {
            Self::distribute_fee(&env, &assets.get_unchecked(i), fees.get_unchecked(i));
        }

        Self::release_reentrancy_guard(&env);

        for i in 0..size {
            let asset = assets.get_unchecked(i);
            let amount = amounts.get_unchecked(i);
            let quote = quotes.get_unchecked(i);
            Self::publish_telemetry(
                &env,
                &receiver_contract,
                &asset,
                "batch",
                size,
                i,
                amount,
                &quote,
                pre_balances.get_unchecked(i),
                post_balances.get_unchecked(i),
            );
            FlashLoanExecuted {
                receiver_contract: receiver_contract.clone(),
                token_address: asset,
                amount,
                fee: quote.fee,
            }
            .publish(&env);
        }

        fees
    }

    /// Multi-hop atomic swap flash loan arbitrage path:
    /// 1. Borrower borrows Asset A.
    /// 2. Swaps A -> B on `amm_pool_ab`.
    /// 3. Swaps B -> C on `amm_pool_bc`.
    /// 4. Verifies net arbitrage value is non-negative using oracle spot prices.
    /// 5. Repays loan in Asset C (or equivalent value) plus tier fee.
    pub fn flash_loan_multi_hop_arbitrage(
        env: Env,
        borrower: Address,
        asset_a: Address,
        asset_b: Address,
        asset_c: Address,
        amm_pool_ab: Address,
        amm_pool_bc: Address,
        oracle: Address,
        amount_a: i128,
        min_amount_c: i128,
    ) -> i128 {
        Self::require_initialized(&env);
        borrower.require_auth();

        if amount_a <= 0 {
            panic_with_error!(env, FlashLoanError::InvalidAmount);
        }

        Self::acquire_reentrancy_guard(&env);

        if !Self::check_token_compliance(&env, &asset_a, &borrower) {
            panic_with_error!(env, FlashLoanError::BorrowerNotCompliant);
        }

        let vault_address = env.current_contract_address();
        let token_a_client = TokenClient::new(&env, &asset_a);
        let pre_bal_a = token_a_client.balance(&vault_address);
        if pre_bal_a < amount_a {
            panic_with_error!(env, FlashLoanError::InsufficientLiquidity);
        }

        let quote = Self::quote_with_balance(&env, &borrower, amount_a, pre_bal_a);
        let fee_a = quote.fee;

        // Step 1: Transfer Asset A from vault to AMM Pool AB
        Self::transfer_from_vault(&env, &asset_a, &amm_pool_ab, amount_a);

        // Step 2: Swap A -> B on AMM Pool AB
        let out_b: i128 = env.invoke_contract(
            &amm_pool_ab,
            &Symbol::new(&env, "swap"),
            (amm_pool_bc.clone(), true, amount_a, 0u128, 64u32).into_val(&env),
        );

        // Step 3: Swap B -> C on AMM Pool BC
        let out_c: i128 = env.invoke_contract(
            &amm_pool_bc,
            &Symbol::new(&env, "swap"),
            (vault_address.clone(), true, out_b, 0u128, 64u32).into_val(&env),
        );

        if out_c < min_amount_c {
            panic_with_error!(env, FlashLoanError::SlippageExceeded);
        }

        // Step 4: Verify net arbitrage value using oracle spot prices
        let price_a: i128 = env.invoke_contract(
            &oracle,
            &Symbol::new(&env, "get_price"),
            (asset_a.clone(),).into_val(&env),
        );
        let price_c: i128 = env.invoke_contract(
            &oracle,
            &Symbol::new(&env, "get_price"),
            (asset_c.clone(),).into_val(&env),
        );

        if price_a <= 0 || price_c <= 0 {
            panic_with_error!(env, FlashLoanError::InvalidOraclePrice);
        }

        let value_in = (amount_a + fee_a)
            .checked_mul(price_a)
            .unwrap_or_else(|| panic_with_error!(env, FlashLoanError::Overflow));
        let value_out = out_c
            .checked_mul(price_c)
            .unwrap_or_else(|| panic_with_error!(env, FlashLoanError::Overflow));

        if value_out < value_in {
            panic_with_error!(env, FlashLoanError::NegativeNetArbitrageValue);
        }

        // Return compliance check
        if !Self::check_token_compliance(&env, &asset_a, &borrower) {
            panic_with_error!(env, FlashLoanError::ReturnStepNotCompliant);
        }

        // Step 5: Distribute fee
        Self::distribute_fee(&env, &asset_c, fee_a);

        Self::release_reentrancy_guard(&env);

        Self::publish_telemetry(
            &env,
            &borrower,
            &asset_a,
            "multi_hop",
            1,
            0,
            amount_a,
            &quote,
            pre_bal_a,
            out_c,
        );

        ArbitrageExecuted {
            borrower,
            asset_in: asset_a,
            asset_out: asset_c,
            amount_in: amount_a,
            amount_out: out_c,
            fee_collected: fee_a,
        }
        .publish(&env);

        out_c
    }

    /// Compute the flash loan fee for `amount` using a specific fee basis points rate.
    pub fn calculate_fee_with_bps(env: Env, amount: i128, fee_bps: u32) -> i128 {
        if amount <= 0 {
            panic_with_error!(env, FlashLoanError::InvalidAmount);
        }
        if fee_bps == 0 {
            return 0;
        }
        let numerator = amount
            .checked_mul(fee_bps as i128)
            .unwrap_or_else(|| panic_with_error!(env, FlashLoanError::Overflow));
        let exact = numerator / BPS_SCALE;
        if numerator % BPS_SCALE != 0 {
            exact + 1
        } else {
            exact
        }
    }

    /// Compute the flash loan fee for `amount` (default 0.09% = 9 bps).
    pub fn calculate_fee(env: Env, amount: i128) -> i128 {
        let fee_bps = Self::fee_bps(env.clone());
        Self::calculate_fee_with_bps(env, amount, fee_bps)
    }

    /// Current flash loan fee in basis points.
    pub fn fee_bps(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::FeeBps)
            .unwrap_or(DEFAULT_FEE_BPS)
    }

    /// Total flash loan fees collected for a given `token_address`.
    pub fn total_fees_collected(env: Env, token_address: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::TotalFeesCollected(token_address))
            .unwrap_or(0)
    }

    // ------------------------------------------------------------------
    // Internal Helpers
    // ------------------------------------------------------------------

    fn quote_with_balance(
        env: &Env,
        borrower: &Address,
        amount: i128,
        pre_balance: i128,
    ) -> FeeQuote {
        let base_fee_bps = Self::get_borrower_fee_bps(env.clone(), borrower.clone());
        // utilization = ceil(amount * 10_000 / pre_balance); amount <= pre_balance
        // so the result is in 1..=10_000.
        let scaled = amount
            .checked_mul(BPS_SCALE)
            .unwrap_or_else(|| panic_with_error!(env, FlashLoanError::Overflow));
        let utilization_bps = ((scaled + pre_balance - 1) / pre_balance) as u32;
        let premium_bps = Self::utilization_premium_bps(env.clone(), utilization_bps);
        let effective_fee_bps = base_fee_bps
            .saturating_add(premium_bps)
            .min(BPS_SCALE as u32);
        let fee = Self::calculate_fee_with_bps(env.clone(), amount, effective_fee_bps);
        FeeQuote {
            base_fee_bps,
            premium_bps,
            effective_fee_bps,
            utilization_bps,
            fee,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_telemetry(
        env: &Env,
        receiver: &Address,
        token: &Address,
        pattern: &str,
        batch_size: u32,
        leg_index: u32,
        amount: i128,
        quote: &FeeQuote,
        pre_balance: i128,
        post_balance: i128,
    ) {
        FlashArbitrageTelemetry {
            receiver: receiver.clone(),
            token_address: token.clone(),
            pattern: Symbol::new(env, pattern),
            batch_size,
            leg_index,
            amount,
            fee: quote.fee,
            base_fee_bps: quote.base_fee_bps,
            effective_fee_bps: quote.effective_fee_bps,
            utilization_bps: quote.utilization_bps,
            pre_balance,
            post_balance,
            ledger: env.ledger().sequence(),
        }
        .publish(env);
    }

    fn acquire_reentrancy_guard(env: &Env) {
        let is_locked: bool = env
            .storage()
            .instance()
            .get(&DataKey::ReentrancyGuard)
            .unwrap_or(false);
        if is_locked {
            panic_with_error!(env, FlashLoanError::ReentrancyDetected);
        }
        env.storage()
            .instance()
            .set(&DataKey::ReentrancyGuard, &true);
    }

    fn release_reentrancy_guard(env: &Env) {
        env.storage()
            .instance()
            .set(&DataKey::ReentrancyGuard, &false);
    }

    fn distribute_fee(env: &Env, token: &Address, fee: i128) {
        if fee <= 0 {
            return;
        }
        // 60% LP reserve (retained in vault / accumulator)
        // 30% Governance treasury
        // 10% Protocol insurance
        let lp_share = (fee * 60) / 100;
        let treasury_share = (fee * 30) / 100;
        let insurance_share = fee - lp_share - treasury_share;

        let prev_fees: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::TotalFeesCollected(token.clone()))
            .unwrap_or(0);
        let updated_fees = prev_fees
            .checked_add(fee)
            .unwrap_or_else(|| panic_with_error!(env, FlashLoanError::Overflow));
        env.storage()
            .persistent()
            .set(&DataKey::TotalFeesCollected(token.clone()), &updated_fees);

        let treasury: Option<Address> = env.storage().instance().get(&DataKey::Treasury);
        if let Some(treasury_addr) = treasury {
            if treasury_share > 0 {
                Self::transfer_from_vault(env, token, &treasury_addr, treasury_share);
            }
        }

        let insurance: Option<Address> = env.storage().instance().get(&DataKey::InsurancePool);
        if let Some(insurance_addr) = insurance {
            if insurance_share > 0 {
                Self::transfer_from_vault(env, token, &insurance_addr, insurance_share);
            }
        }

        FeeDistributed {
            token_address: token.clone(),
            lp_share,
            treasury_share,
            insurance_share,
        }
        .publish(env);
    }

    fn require_initialized(env: &Env) {
        if !env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, FlashLoanError::NotInitialized);
        }
    }

    fn require_admin(env: &Env, admin: &Address) {
        let stored_admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, FlashLoanError::NotInitialized));
        admin.require_auth();
        if admin != &stored_admin {
            panic_with_error!(env, FlashLoanError::Unauthorized);
        }
    }

    fn compliance_for(env: &Env, token: &Address) -> Address {
        if let Some(c) = env
            .storage()
            .persistent()
            .get::<_, Address>(&DataKey::TokenCompliance(token.clone()))
        {
            return c;
        }
        env.storage()
            .instance()
            .get(&DataKey::ComplianceContract)
            .unwrap_or_else(|| panic_with_error!(env, FlashLoanError::NotInitialized))
    }

    fn check_token_compliance(env: &Env, token: &Address, address: &Address) -> bool {
        let compliance = Self::compliance_for(env, token);
        ComplianceClient::new(env, &compliance).is_allowed(address)
    }

    fn transfer_from_vault(env: &Env, token: &Address, to: &Address, amount: i128) {
        if amount <= 0 {
            return;
        }
        let contract_address = env.current_contract_address();
        env.authorize_as_current_contract(soroban_sdk::vec![
            env,
            soroban_sdk::auth::InvokerContractAuthEntry::Contract(
                soroban_sdk::auth::SubContractInvocation {
                    context: soroban_sdk::auth::ContractContext {
                        contract: token.clone(),
                        fn_name: Symbol::new(env, "transfer"),
                        args: (contract_address.clone(), to.clone(), amount).into_val(env),
                    },
                    sub_invocations: soroban_sdk::vec![env],
                },
            ),
        ]);
        TokenClient::new(env, token).transfer(&contract_address, to, &amount);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Events as _};

    #[derive(Clone)]
    #[contracttype]
    enum MockTokenKey {
        Balance(Address),
    }

    #[contract]
    pub struct MockRwaToken;

    #[contractimpl]
    impl MockRwaToken {
        pub fn mint(env: Env, to: Address, amount: i128) {
            let bal = Self::balance(env.clone(), to.clone());
            env.storage()
                .persistent()
                .set(&MockTokenKey::Balance(to), &(bal + amount));
        }

        pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
            let from_bal = Self::balance(env.clone(), from.clone());
            assert!(from_bal >= amount, "insufficient balance");
            env.storage()
                .persistent()
                .set(&MockTokenKey::Balance(from), &(from_bal - amount));
            let to_bal = Self::balance(env.clone(), to.clone());
            env.storage()
                .persistent()
                .set(&MockTokenKey::Balance(to), &(to_bal + amount));
        }

        pub fn balance(env: Env, id: Address) -> i128 {
            env.storage()
                .persistent()
                .get(&MockTokenKey::Balance(id))
                .unwrap_or(0)
        }
    }

    #[derive(Clone)]
    #[contracttype]
    enum MockComplianceKey {
        Allowed(Address),
    }

    #[contract]
    pub struct MockCompliance;

    #[contractimpl]
    impl MockCompliance {
        pub fn set_allowed(env: Env, address: Address, allowed: bool) {
            env.storage()
                .persistent()
                .set(&MockComplianceKey::Allowed(address), &allowed);
        }

        pub fn is_allowed(env: Env, address: Address) -> bool {
            env.storage()
                .persistent()
                .get(&MockComplianceKey::Allowed(address))
                .unwrap_or(true)
        }
    }

    #[derive(Clone)]
    #[contracttype]
    pub enum ReceiverMode {
        RepayInFull(Address),
        Underpay(Address),
        RevokeComplianceOnReturn(Address, Address),
        AttemptReentrancy(Address),
        /// Repay every batch leg with its fee.
        BatchRepayInFull(Address),
        /// Repay leg 0 in full but only the principal of every later leg.
        BatchPartialRepay(Address),
        /// Repay in full, then revoke the receiver on the given compliance.
        BatchRevokeCompliance(Address, Address),
        /// Re-enter `flash_loan_batch` from inside the batch callback.
        BatchReenter(Address),
        /// Re-enter single `flash_loan` from inside the batch callback.
        BatchReenterSingle(Address),
    }

    #[derive(Clone)]
    #[contracttype]
    enum ReceiverKey {
        Mode,
    }

    #[contract]
    pub struct MockFlashReceiver;

    #[contractimpl]
    impl MockFlashReceiver {
        pub fn set_mode(env: Env, mode: ReceiverMode) {
            env.storage().instance().set(&ReceiverKey::Mode, &mode);
        }

        pub fn on_flash_loan(
            env: Env,
            _initiator: Address,
            token_address: Address,
            amount: i128,
            fee: i128,
            data: Bytes,
        ) {
            let mode: ReceiverMode = env.storage().instance().get(&ReceiverKey::Mode).unwrap();
            let self_addr = env.current_contract_address();
            match mode {
                ReceiverMode::RepayInFull(vault) => {
                    let repay = amount + fee;
                    Self::send_tokens(&env, &token_address, &self_addr, &vault, repay);
                }
                ReceiverMode::Underpay(vault) => {
                    // Only repay principal without the fee
                    Self::send_tokens(&env, &token_address, &self_addr, &vault, amount);
                }
                ReceiverMode::RevokeComplianceOnReturn(vault, compliance) => {
                    let repay = amount + fee;
                    Self::send_tokens(&env, &token_address, &self_addr, &vault, repay);
                    MockComplianceClient::new(&env, &compliance).set_allowed(&self_addr, &false);
                }
                ReceiverMode::AttemptReentrancy(vault) => {
                    FlashLoanEngineClient::new(&env, &vault).flash_loan(
                        &self_addr,
                        &token_address,
                        &amount,
                        &data,
                    );
                }
                _ => panic!("batch mode used for single loan"),
            }
        }

        pub fn on_flash_loan_batch(
            env: Env,
            _initiator: Address,
            assets: Vec<Address>,
            amounts: Vec<i128>,
            fees: Vec<i128>,
            data: Bytes,
        ) {
            let mode: ReceiverMode = env.storage().instance().get(&ReceiverKey::Mode).unwrap();
            let self_addr = env.current_contract_address();
            let repay_all = |vault: &Address, with_fee_from: u32| {
                for i in 0..assets.len() {
                    let fee = if i < with_fee_from {
                        fees.get_unchecked(i)
                    } else {
                        0
                    };
                    let repay = amounts.get_unchecked(i) + fee;
                    Self::send_tokens(&env, &assets.get_unchecked(i), &self_addr, vault, repay);
                }
            };
            match mode {
                ReceiverMode::BatchRepayInFull(vault) => repay_all(&vault, assets.len()),
                ReceiverMode::BatchPartialRepay(vault) => repay_all(&vault, 1),
                ReceiverMode::BatchRevokeCompliance(vault, compliance) => {
                    repay_all(&vault, assets.len());
                    MockComplianceClient::new(&env, &compliance).set_allowed(&self_addr, &false);
                }
                ReceiverMode::BatchReenter(vault) => {
                    FlashLoanEngineClient::new(&env, &vault)
                        .flash_loan_batch(&assets, &amounts, &self_addr, &data);
                }
                ReceiverMode::BatchReenterSingle(vault) => {
                    FlashLoanEngineClient::new(&env, &vault).flash_loan(
                        &self_addr,
                        &assets.get_unchecked(0),
                        &amounts.get_unchecked(0),
                        &data,
                    );
                }
                _ => panic!("single mode used for batch loan"),
            }
        }

        fn send_tokens(env: &Env, token: &Address, from: &Address, to: &Address, amount: i128) {
            env.authorize_as_current_contract(soroban_sdk::vec![
                env,
                soroban_sdk::auth::InvokerContractAuthEntry::Contract(
                    soroban_sdk::auth::SubContractInvocation {
                        context: soroban_sdk::auth::ContractContext {
                            contract: token.clone(),
                            fn_name: Symbol::new(env, "transfer"),
                            args: (from.clone(), to.clone(), amount).into_val(env),
                        },
                        sub_invocations: soroban_sdk::vec![env],
                    },
                ),
            ]);
            MockRwaTokenClient::new(env, token).transfer(from, to, &amount);
        }
    }

    #[contract]
    pub struct MockAmm;

    #[contractimpl]
    impl MockAmm {
        pub fn swap(
            _env: Env,
            _to: Address,
            _zero_for_one: bool,
            amount_specified: i128,
            _sqrt_price_limit: u128,
            _max_ticks_crossed: u32,
        ) -> i128 {
            // Mock output with 10% gain
            (amount_specified * 110) / 100
        }
    }

    #[contract]
    pub struct MockOracle;

    #[contractimpl]
    impl MockOracle {
        pub fn get_price(_env: Env, _asset: Address) -> i128 {
            100 // Unit price 100
        }
    }

    struct Setup {
        env: Env,
        admin: Address,
        treasury: Address,
        insurance: Address,
        gov_token_id: Address,
        token_id: Address,
        token_b_id: Address,
        compliance_id: Address,
        vault_id: Address,
        receiver_id: Address,
        token: MockRwaTokenClient<'static>,
        token_b: MockRwaTokenClient<'static>,
        gov_token: MockRwaTokenClient<'static>,
        compliance: MockComplianceClient<'static>,
        vault: FlashLoanEngineClient<'static>,
        receiver: MockFlashReceiverClient<'static>,
    }

    fn setup() -> Setup {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let insurance = Address::generate(&env);
        let token_id = env.register(MockRwaToken, ());
        let token_b_id = env.register(MockRwaToken, ());
        let gov_token_id = env.register(MockRwaToken, ());
        let compliance_id = env.register(MockCompliance, ());
        let vault_id = env.register(FlashLoanEngine, ());
        let receiver_id = env.register(MockFlashReceiver, ());

        let token = MockRwaTokenClient::new(&env, &token_id);
        let token_b = MockRwaTokenClient::new(&env, &token_b_id);
        let gov_token = MockRwaTokenClient::new(&env, &gov_token_id);
        let compliance = MockComplianceClient::new(&env, &compliance_id);
        let vault = FlashLoanEngineClient::new(&env, &vault_id);
        let receiver = MockFlashReceiverClient::new(&env, &receiver_id);

        vault.initialize(&admin, &compliance_id, &treasury);
        vault.set_insurance_pool(&admin, &insurance);
        vault.set_governance_token(&admin, &gov_token_id);

        token.mint(&vault_id, &1_000_000);
        token.mint(&receiver_id, &10_000);
        token_b.mint(&vault_id, &500_000);
        token_b.mint(&receiver_id, &10_000);

        Setup {
            env,
            admin,
            treasury,
            insurance,
            gov_token_id,
            token_id,
            token_b_id,
            compliance_id,
            vault_id,
            receiver_id,
            token,
            token_b,
            gov_token,
            compliance,
            vault,
            receiver,
        }
    }

    #[test]
    fn successful_flash_loan_verifies_compliance_and_collects_fee() {
        let s = setup();
        s.compliance.set_allowed(&s.receiver_id, &true);
        s.receiver
            .set_mode(&ReceiverMode::RepayInFull(s.vault_id.clone()));

        // Borrow 100,000 -> 0.09% fee (9 bps) = 90
        let fee = s.vault.flash_loan(
            &s.receiver_id,
            &s.token_id,
            &100_000,
            &Bytes::from_slice(&s.env, b"arb"),
        );
        assert_eq!(fee, 90);
        assert_eq!(s.vault.total_fees_collected(&s.token_id), 90);
    }

    #[test]
    fn fee_tier_governance_discount_and_liquidator_waiver() {
        let s = setup();
        let borrower = Address::generate(&s.env);

        // Standard rate: 9 bps
        assert_eq!(s.vault.get_borrower_fee_bps(&borrower), 9);

        // Holding governance token: 5 bps
        s.gov_token.mint(&borrower, &100);
        assert_eq!(s.vault.get_borrower_fee_bps(&borrower), 5);

        // Whitelisted liquidator: 0 bps (waived)
        s.vault.set_liquidator_whitelist(&s.admin, &borrower, &true);
        assert_eq!(s.vault.get_borrower_fee_bps(&borrower), 0);
    }

    fn batch_assets(s: &Setup) -> (Vec<Address>, Vec<i128>) {
        (
            soroban_sdk::vec![&s.env, s.token_id.clone(), s.token_b_id.clone()],
            soroban_sdk::vec![&s.env, 100_000i128, 50_000i128],
        )
    }

    /// Balances of (vault, receiver) for both tokens, used to prove rollback.
    fn balances(s: &Setup) -> [i128; 4] {
        [
            s.token.balance(&s.vault_id),
            s.token.balance(&s.receiver_id),
            s.token_b.balance(&s.vault_id),
            s.token_b.balance(&s.receiver_id),
        ]
    }

    fn assert_rolled_back(s: &Setup, before: [i128; 4]) {
        assert_eq!(balances(s), before, "balances must be untouched");
        assert_eq!(s.vault.total_fees_collected(&s.token_id), 0);
        assert_eq!(s.vault.total_fees_collected(&s.token_b_id), 0);
        // Reentrancy guard must not be left locked: a fresh loan succeeds.
        // The probe is fee-free (liquidator waiver) so it leaves no trace.
        s.vault
            .set_liquidator_whitelist(&s.admin, &s.receiver_id, &true);
        s.receiver
            .set_mode(&ReceiverMode::RepayInFull(s.vault_id.clone()));
        s.vault
            .flash_loan(&s.receiver_id, &s.token_id, &1_000, &Bytes::new(&s.env));
        s.vault
            .set_liquidator_whitelist(&s.admin, &s.receiver_id, &false);
        assert_eq!(balances(s), before);
    }

    #[test]
    fn batch_flash_loan_repays_every_asset_and_collects_fees() {
        let s = setup();
        s.receiver
            .set_mode(&ReceiverMode::BatchRepayInFull(s.vault_id.clone()));
        let (assets, amounts) = batch_assets(&s);

        let fees = s
            .vault
            .flash_loan_batch(&assets, &amounts, &s.receiver_id, &Bytes::new(&s.env));

        // 100_000 of 1_000_000 (10%) and 50_000 of 500_000 (10%): below kink, 9 bps.
        assert_eq!(fees, soroban_sdk::vec![&s.env, 90i128, 45i128]);
        assert_eq!(s.vault.total_fees_collected(&s.token_id), 90);
        assert_eq!(s.vault.total_fees_collected(&s.token_b_id), 45);
        // 30% treasury + 10% insurance leave the vault, 60% stays as LP reserve.
        assert_eq!(s.token.balance(&s.vault_id), 1_000_000 + 54);
        assert_eq!(s.token_b.balance(&s.vault_id), 500_000 + 27);
        assert_eq!(s.token.balance(&s.treasury), 27);
        assert_eq!(s.token.balance(&s.insurance), 9);
    }

    #[test]
    fn batch_partial_repay_reverts_every_leg_atomically() {
        let s = setup();
        s.receiver
            .set_mode(&ReceiverMode::BatchPartialRepay(s.vault_id.clone()));
        let (assets, amounts) = batch_assets(&s);
        let before = balances(&s);

        let res =
            s.vault
                .try_flash_loan_batch(&assets, &amounts, &s.receiver_id, &Bytes::new(&s.env));
        assert_eq!(res, Err(Ok(FlashLoanError::FlashLoanNotRepaid.into())));
        // Leg 0 was repaid in full, yet its transfers are rolled back too.
        assert_rolled_back(&s, before);
    }

    #[test]
    fn batch_reentrancy_is_rejected_and_rolled_back() {
        let s = setup();
        let (assets, amounts) = batch_assets(&s);
        let before = balances(&s);

        s.receiver
            .set_mode(&ReceiverMode::BatchReenter(s.vault_id.clone()));
        let res =
            s.vault
                .try_flash_loan_batch(&assets, &amounts, &s.receiver_id, &Bytes::new(&s.env));
        assert!(res.is_err());
        assert_rolled_back(&s, before);

        s.receiver
            .set_mode(&ReceiverMode::BatchReenterSingle(s.vault_id.clone()));
        let res =
            s.vault
                .try_flash_loan_batch(&assets, &amounts, &s.receiver_id, &Bytes::new(&s.env));
        assert!(res.is_err());
        assert_rolled_back(&s, before);
    }

    #[test]
    fn single_loan_reentrancy_is_rejected() {
        let s = setup();
        s.receiver
            .set_mode(&ReceiverMode::AttemptReentrancy(s.vault_id.clone()));
        let before = balances(&s);
        let res = s
            .vault
            .try_flash_loan(&s.receiver_id, &s.token_id, &1_000, &Bytes::new(&s.env));
        assert!(res.is_err());
        assert_rolled_back(&s, before);
    }

    #[test]
    fn batch_checks_compliance_of_every_token_before_disbursement() {
        let s = setup();
        // token_b is gated by its own compliance contract that rejects the receiver.
        let token_b_compliance = s.env.register(MockCompliance, ());
        MockComplianceClient::new(&s.env, &token_b_compliance).set_allowed(&s.receiver_id, &false);
        s.vault
            .set_token_compliance(&s.admin, &s.token_b_id, &token_b_compliance);
        assert_eq!(s.vault.token_compliance(&s.token_b_id), token_b_compliance);
        assert_eq!(s.vault.token_compliance(&s.token_id), s.compliance_id);

        s.receiver
            .set_mode(&ReceiverMode::BatchRepayInFull(s.vault_id.clone()));
        let (assets, amounts) = batch_assets(&s);
        let before = balances(&s);
        let res =
            s.vault
                .try_flash_loan_batch(&assets, &amounts, &s.receiver_id, &Bytes::new(&s.env));
        assert_eq!(res, Err(Ok(FlashLoanError::BorrowerNotCompliant.into())));
        assert_rolled_back(&s, before);

        // Clearing the binding falls back to the engine-wide allowlist.
        s.vault.clear_token_compliance(&s.admin, &s.token_b_id);
        s.receiver
            .set_mode(&ReceiverMode::BatchRepayInFull(s.vault_id.clone()));
        s.vault
            .flash_loan_batch(&assets, &amounts, &s.receiver_id, &Bytes::new(&s.env));
    }

    #[test]
    fn batch_return_step_compliance_revocation_reverts() {
        let s = setup();
        let token_b_compliance = s.env.register(MockCompliance, ());
        s.vault
            .set_token_compliance(&s.admin, &s.token_b_id, &token_b_compliance);
        s.receiver.set_mode(&ReceiverMode::BatchRevokeCompliance(
            s.vault_id.clone(),
            token_b_compliance.clone(),
        ));
        let (assets, amounts) = batch_assets(&s);
        let before = balances(&s);
        let res =
            s.vault
                .try_flash_loan_batch(&assets, &amounts, &s.receiver_id, &Bytes::new(&s.env));
        assert_eq!(res, Err(Ok(FlashLoanError::ReturnStepNotCompliant.into())));
        assert_rolled_back(&s, before);
        // The revocation itself was rolled back as well.
        assert!(MockComplianceClient::new(&s.env, &token_b_compliance).is_allowed(&s.receiver_id));
    }

    #[test]
    fn batch_input_validation() {
        let s = setup();
        let data = Bytes::new(&s.env);
        let empty_a: Vec<Address> = Vec::new(&s.env);
        let empty_n: Vec<i128> = Vec::new(&s.env);
        assert_eq!(
            s.vault
                .try_flash_loan_batch(&empty_a, &empty_n, &s.receiver_id, &data),
            Err(Ok(FlashLoanError::InvalidBatch.into()))
        );
        let (assets, _) = batch_assets(&s);
        assert_eq!(
            s.vault.try_flash_loan_batch(
                &assets,
                &soroban_sdk::vec![&s.env, 1i128],
                &s.receiver_id,
                &data
            ),
            Err(Ok(FlashLoanError::InvalidBatch.into()))
        );
        assert_eq!(
            s.vault.try_flash_loan_batch(
                &soroban_sdk::vec![&s.env, s.token_id.clone(), s.token_id.clone()],
                &soroban_sdk::vec![&s.env, 1i128, 1i128],
                &s.receiver_id,
                &data
            ),
            Err(Ok(FlashLoanError::DuplicateBatchAsset.into()))
        );
        assert_eq!(
            s.vault.try_flash_loan_batch(
                &assets,
                &soroban_sdk::vec![&s.env, 1i128, 0i128],
                &s.receiver_id,
                &data
            ),
            Err(Ok(FlashLoanError::InvalidAmount.into()))
        );
        assert_eq!(
            s.vault.try_flash_loan_batch(
                &assets,
                &soroban_sdk::vec![&s.env, 1i128, 500_001i128],
                &s.receiver_id,
                &data
            ),
            Err(Ok(FlashLoanError::InsufficientLiquidity.into()))
        );
        let mut too_many_a: Vec<Address> = Vec::new(&s.env);
        let mut too_many_n: Vec<i128> = Vec::new(&s.env);
        for _ in 0..=MAX_BATCH_ASSETS {
            too_many_a.push_back(Address::generate(&s.env));
            too_many_n.push_back(1);
        }
        assert_eq!(
            s.vault
                .try_flash_loan_batch(&too_many_a, &too_many_n, &s.receiver_id, &data),
            Err(Ok(FlashLoanError::InvalidBatch.into()))
        );
    }

    #[test]
    fn utilization_curve_adds_premium_above_kink() {
        let s = setup();
        let borrower = Address::generate(&s.env);
        assert_eq!(
            s.vault.fee_curve(),
            UtilizationFeeCurve {
                kink_utilization_bps: DEFAULT_KINK_UTILIZATION_BPS,
                max_premium_bps: DEFAULT_MAX_PREMIUM_BPS,
            }
        );

        // At or below the 80% kink: plain tier fee.
        assert_eq!(s.vault.utilization_premium_bps(&0), 0);
        assert_eq!(s.vault.utilization_premium_bps(&8_000), 0);
        let q = s.vault.quote_fee(&borrower, &s.token_id, &800_000);
        assert_eq!(q.utilization_bps, 8_000);
        assert_eq!(q.effective_fee_bps, 9);
        assert_eq!(q.fee, 720);

        // Halfway between kink and full: ceil(91 * 1000 / 2000) = 46.
        assert_eq!(s.vault.utilization_premium_bps(&9_000), 46);
        let q = s.vault.quote_fee(&borrower, &s.token_id, &900_000);
        assert_eq!(
            (q.base_fee_bps, q.premium_bps, q.effective_fee_bps),
            (9, 46, 55)
        );
        assert_eq!(q.fee, 4_950);

        // Full drain: base + max premium = 100 bps.
        let q = s.vault.quote_fee(&borrower, &s.token_id, &1_000_000);
        assert_eq!(
            (q.utilization_bps, q.effective_fee_bps, q.fee),
            (10_000, 100, 10_000)
        );

        // Premium never rounds to zero once past the kink.
        assert_eq!(s.vault.utilization_premium_bps(&8_001), 1);

        // Fee tiers still set the base; the premium applies on top.
        s.vault.set_liquidator_whitelist(&s.admin, &borrower, &true);
        let q = s.vault.quote_fee(&borrower, &s.token_id, &900_000);
        assert_eq!((q.base_fee_bps, q.effective_fee_bps), (0, 46));
    }

    #[test]
    fn high_utilization_loan_charges_risk_premium() {
        let s = setup();
        s.token.mint(&s.receiver_id, &10_000);
        s.receiver
            .set_mode(&ReceiverMode::RepayInFull(s.vault_id.clone()));
        let fee = s
            .vault
            .flash_loan(&s.receiver_id, &s.token_id, &900_000, &Bytes::new(&s.env));
        assert_eq!(fee, 4_950);
        assert_eq!(s.vault.total_fees_collected(&s.token_id), 4_950);
    }

    #[test]
    fn fee_curve_admin_validation() {
        let s = setup();
        s.vault.set_fee_curve(&s.admin, &5_000, &200);
        assert_eq!(s.vault.utilization_premium_bps(&7_500), 100);
        assert_eq!(
            s.vault.try_set_fee_curve(&s.admin, &10_000, &10),
            Err(Ok(FlashLoanError::InvalidFeeCurve.into()))
        );
        assert_eq!(
            s.vault.try_set_fee_curve(&s.admin, &1_000, &10_001),
            Err(Ok(FlashLoanError::InvalidFeeCurve.into()))
        );
        let stranger = Address::generate(&s.env);
        assert_eq!(
            s.vault.try_set_fee_curve(&stranger, &1_000, &10),
            Err(Ok(FlashLoanError::Unauthorized.into()))
        );
        // Effective fee is capped at 100%.
        s.vault.set_fee_bps(&s.admin, &10_000);
        s.vault.set_fee_curve(&s.admin, &0, &10_000);
        let q = s
            .vault
            .quote_fee(&Address::generate(&s.env), &s.token_id, &1_000_000);
        assert_eq!(q.effective_fee_bps, 10_000);
    }

    #[test]
    fn batch_emits_telemetry_per_leg() {
        let s = setup();
        s.receiver
            .set_mode(&ReceiverMode::BatchRepayInFull(s.vault_id.clone()));
        let (assets, amounts) = batch_assets(&s);
        s.vault
            .flash_loan_batch(&assets, &amounts, &s.receiver_id, &Bytes::new(&s.env));

        let all = s.env.events().all().filter_by_contract(&s.vault_id);
        let telemetry = all
            .events()
            .iter()
            .filter(|e| {
                let soroban_sdk::xdr::ContractEventBody::V0(body) = &e.body;
                matches!(
                    body.topics.first(),
                    Some(soroban_sdk::xdr::ScVal::Symbol(sym))
                        if sym.as_slice() == b"flash_arbitrage_telemetry"
                )
            })
            .count();
        assert_eq!(telemetry, 2);
    }

    #[test]
    fn multi_hop_atomic_swap_arbitrage_flow() {
        let s = setup();
        let pool_ab = s.env.register(MockAmm, ());
        let pool_bc = s.env.register(MockAmm, ());
        let oracle = s.env.register(MockOracle, ());

        let asset_a = s.token_id.clone();
        let asset_b = Address::generate(&s.env);
        // asset_c must be a real token: the fee is redistributed in asset_c.
        // The mock AMM only returns amounts, so fund the vault with the
        // asset_c output a real pool would have delivered.
        let asset_c = s.env.register(MockRwaToken, ());
        MockRwaTokenClient::new(&s.env, &asset_c).mint(&s.vault_id, &12_100);

        let out = s.vault.flash_loan_multi_hop_arbitrage(
            &s.receiver_id,
            &asset_a,
            &asset_b,
            &asset_c,
            &pool_ab,
            &pool_bc,
            &oracle,
            &10_000,
            &10_000,
        );
        assert!(out > 10_000);
        assert_eq!(s.vault.total_fees_collected(&asset_c), 9);
    }
}
