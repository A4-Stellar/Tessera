//! Asset-token contract — good-faith reconstruction of the deployed testnet
//! Includes issue #40: Automated Share Buyback & Capital Reduction module
//! (`buyback.rs`).
//! contract at `CBMCWLSQSWUTLUJFCNBHNBSXMUM3XU7NAQ5TSNERW4HA4ZZBYHLG4ECZ`,
//! built from `docs/app/docs/contracts/asset-token/page.mdx` and
//! cross-checked against the `RawMetadata` shape `api/src/indexer/mod.rs`
//! already decodes from that live contract. See the repository root
//! `contracts/` entry in the pull request description for the full
//! reconstruction caveat.
#![no_std]

pub mod buyback;
pub mod clawback;
pub mod emergency;
pub mod multi_class;
pub mod permit;
pub mod redemption_pool;
pub mod stock_split;

#[cfg(test)]
#[path = "test.rs"]
mod tests;

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short,
    xdr::ToXdr, Address, Bytes, BytesN, Env, IntoVal, String, Symbol, Val, Vec,
};
pub use clawback::{ClawbackConfig, ClawbackProposal, ClawbackStatus, PartialFreezeRecord};
use tessera_common::post_quantum::{
    self, HybridPqProof, MlDsaError, SecurityLevel, SplitSignatureMeta, VerificationMode,
};

#[contracttype]
#[derive(Clone)]
pub struct AssetMetadata {
    pub name: String,
    pub symbol: String,
    pub asset_type: String,
    pub total_supply: i128,
    pub decimals: u32,
    pub admin: Address,
    pub compliance_contract: Address,
    pub asset_description: String,
    pub valuation: i128,
    pub paused: bool,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    Unauthorized = 3,
    InsufficientBalance = 4,
    InvalidAmount = 5,
    Paused = 6,
    SenderNotCompliant = 7,
    RecipientNotCompliant = 8,
    Overflow = 9,
    /// Appended for issue #10 (holding-period lockups). Placed after the
    /// highest pre-existing error code (9) rather than renumbering anything.
    /// Issue #10 — holding-period lockups.
    Locked = 10,
    /// Issue #90: split ratio is zero, or the cumulative multiplier overflows.
    InvalidSplitRatio = 11,
    NotLiquidated = 12,
    AlreadyLiquidated = 13,
    StablecoinNotConfigured = 14,
    RedemptionExceedsAllocation = 15,
    VaultConfigured = 16,
    InvalidVault = 17,
    MultiClassDisabled = 40,
    MultiClassEnabled = 41,
    InvalidShareClass = 42,
    ClassTransferDisabled = 43,
    InvalidConversion = 44,
    NonZeroSupply = 45,
    AccountingMigrationRequired = 46,
    VelocityExceeded = 47,
    PermitInvalidNonce = 48,
    PermitExpired = 49,
    PermitInvalidOwnerKey = 50,
    InsufficientAllowance = 51,
    AllowanceExpired = 52,
    /// Issue #478: the amount is above the compliance contract's board
    /// threshold; request it with `request_transfer` on the compliance
    /// contract instead.
    BoardApprovalRequired = 53,
    /// Issue #540: Hybrid post-quantum authentication failed.
    PqAuthFailed = 54,
    PqAttestationExpired = 55,
    PqReplayDetected = 56,
    PqNativeVerifyUnavailable = 57,
    /// Issue #542: court-order partial freeze & dual-control forced clawback.
    BalanceFrozen = 58,
    InvalidCaseId = 59,
    ClawbackNotConfigured = 60,
    ClawbackNotFound = 61,
    InvalidClawbackState = 62,
    ClawbackNotApproved = 63,
    ClawbackTimelockActive = 64,
    InvalidTimelockDelay = 65,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssetStatus {
    Active,
    Liquidated,
}

#[derive(Clone)]
#[contracttype]
enum DataKey {
    Admin,
    Name,
    Symbol,
    AssetType,
    TotalSupply,
    Decimals,
    Compliance,
    Description,
    Valuation,
    Paused,
    Balance(Address),
    /// Issue #10: ledger sequence at/after which `holder` may transfer or
    /// burn. Absent (or `0`) means no lockup is in effect.
    Lockup(Address),
    /// Issue #90: number of splits executed so far.
    SplitCount,
    /// Issue #90: `(numerator, denominator)` of the split with this 1-based index.
    Split(u32),
    /// Issue #90: cumulative `(numerator, denominator)` multiplier (reduced).
    SplitMultiplier,
    /// Issue #90: number of splits already applied to this holder's stored balance.
    HolderEpoch(Address),
    AssetStatus,
    Stablecoin,
    LiquidationSupply,
    LiquidationProceeds,
    Redeemed(Address),
    EmergencyVault,
    HoldersComplete,
    HolderCount,
    HolderAt(u32),
    HolderIndexed(Address),
    PermitNonceV1(Address, Address),
    PermitAllowanceV1(Address, Address),
    /// Issue #542: partial balance freeze & dual-control clawback state.
    PartialFreeze(Address),
    ClawbackConfig,
    NextClawbackId,
    ClawbackProposal(u64),
}

#[contract]
pub struct AssetTokenContract;

#[contractimpl]
impl AssetTokenContract {
    #[allow(clippy::too_many_arguments)]
    pub fn initialize(
        env: Env,
        admin: Address,
        name: String,
        symbol: String,
        asset_type: String,
        total_supply: i128,
        decimals: u32,
        compliance_contract: Address,
        asset_description: String,
        valuation: i128,
    ) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::AlreadyInitialized);
        }
        admin.require_auth();
        if total_supply < 0 || valuation < 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        if !Self::compliance_allows(&env, &compliance_contract, &admin) {
            panic_with_error!(env, Error::RecipientNotCompliant);
        }

        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Name, &name);
        env.storage().instance().set(&DataKey::Symbol, &symbol);
        env.storage()
            .instance()
            .set(&DataKey::AssetType, &asset_type);
        env.storage()
            .instance()
            .set(&DataKey::TotalSupply, &total_supply);
        env.storage().instance().set(&DataKey::Decimals, &decimals);
        env.storage()
            .instance()
            .set(&DataKey::Compliance, &compliance_contract);
        env.storage()
            .instance()
            .set(&DataKey::Description, &asset_description);
        env.storage()
            .instance()
            .set(&DataKey::Valuation, &valuation);
        env.storage().instance().set(&DataKey::Paused, &false);
        env.storage()
            .instance()
            .set(&DataKey::AssetStatus, &AssetStatus::Active);
        env.storage()
            .instance()
            .set(&DataKey::HoldersComplete, &true);

        stock_split::set_balance(&env, &admin.clone(), total_supply);

        // Mirrors the deployed contract's documented initial-mint event.
        env.events()
            .publish((symbol_short!("mint"), admin), total_supply);
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        multi_class::require_single_class(&env);
        from.require_auth();
        Self::require_transferable(&env, &from, &to, amount);
        Self::execute_transfer(&env, &from, &to, amount);
    }

    pub fn permit(
        env: Env,
        owner: Address,
        spender: Address,
        amount: i128,
        deadline_ledger: u32,
        signature: BytesN<64>,
    ) {
        permit::permit(&env, &owner, &spender, amount, deadline_ledger, &signature);
    }

    pub fn allowance(env: Env, owner: Address, spender: Address) -> i128 {
        permit::allowance(&env, &owner, &spender)
    }

    pub fn approve(
        env: Env,
        owner: Address,
        spender: Address,
        amount: i128,
        expiration_ledger: u32,
    ) {
        owner.require_auth();
        if amount < 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        env.storage().persistent().set(
            &DataKey::PermitAllowanceV1(owner.clone(), spender.clone()),
            &permit::AllowanceValue {
                amount,
                expiration_ledger,
            },
        );
        env.events().publish(
            (symbol_short!("approve"), owner, spender),
            (amount, expiration_ledger),
        );
    }

    pub fn transfer_from(env: Env, spender: Address, from: Address, to: Address, amount: i128) {
        multi_class::require_single_class(&env);
        spender.require_auth();
        Self::require_transferable(&env, &from, &to, amount);
        permit::spend(&env, &from, &spender, amount);
        Self::execute_transfer(&env, &from, &to, amount);
    }

    /// Issue #478: settle a transfer the compliance contract's board approved
    /// (m-of-n `co_sign`). Only the configured compliance contract may call
    /// this. It has already re-checked the allowlist and velocity caps for
    /// both parties, which is why this path does not call back into it:
    /// Soroban does not allow the compliance contract to be re-entered.
    /// Pause, liquidation and lockups still apply.
    pub fn board_transfer(env: Env, from: Address, to: Address, amount: i128) {
        multi_class::require_single_class(&env);
        let compliance: Address = env.storage().instance().get(&DataKey::Compliance).unwrap();
        compliance.require_auth();
        Self::require_not_paused(&env);
        Self::require_active(&env);
        Self::require_not_locked(&env, &from);
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        Self::execute_transfer(&env, &from, &to, amount);
    }

    pub fn mint(env: Env, admin: Address, to: Address, amount: i128) {
        multi_class::require_single_class(&env);
        Self::require_admin(&env, &admin);
        Self::require_not_paused(&env);
        Self::require_active(&env);
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }

        let compliance: Address = env.storage().instance().get(&DataKey::Compliance).unwrap();
        if !Self::compliance_allows(&env, &compliance, &to) {
            panic_with_error!(env, Error::RecipientNotCompliant);
        }

        let total_supply: i128 = env.storage().instance().get(&DataKey::TotalSupply).unwrap();
        let new_total = total_supply
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage()
            .instance()
            .set(&DataKey::TotalSupply, &new_total);

        let to_balance = Self::balance(env.clone(), to.clone());
        let new_balance = to_balance
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        stock_split::set_balance(&env, &to.clone(), new_balance);

        env.events().publish((symbol_short!("mint"), to), amount);
    }

    // ---- Hybrid Post-Quantum Mint Auth (Issue #540) ----

    pub fn configure_pq_oracle(
        env: Env,
        admin: Address,
        oracle_threshold_pk: BytesN<32>,
        mode: VerificationMode,
    ) {
        Self::require_admin(&env, &admin);
        post_quantum::configure_oracle(&env, oracle_threshold_pk, mode);
    }

    pub fn set_pq_verification_mode(env: Env, admin: Address, mode: VerificationMode) {
        Self::require_admin(&env, &admin);
        post_quantum::set_verification_mode(&env, mode)
            .unwrap_or_else(|e| Self::panic_pq_error(&env, e));
    }

    pub fn register_pq_key(
        env: Env,
        admin: Address,
        ed25519_pk: BytesN<32>,
        ml_dsa_pk: Bytes,
        level: SecurityLevel,
    ) -> BytesN<32> {
        Self::require_admin(&env, &admin);
        post_quantum::register_pq_key(&env, &ed25519_pk, &ml_dsa_pk, level)
            .unwrap_or_else(|e| Self::panic_pq_error(&env, e))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_pq_signature_chunk(
        env: Env,
        admin: Address,
        tx_hash: BytesN<32>,
        key_hash: BytesN<32>,
        level: SecurityLevel,
        chunk_index: u32,
        total_chunks: u32,
        chunk: Bytes,
    ) -> SplitSignatureMeta {
        Self::require_admin(&env, &admin);
        post_quantum::store_signature_chunk(
            &env,
            &tx_hash,
            &key_hash,
            level,
            chunk_index,
            total_chunks,
            &chunk,
        )
        .unwrap_or_else(|e| Self::panic_pq_error(&env, e))
    }

    /// Canonical transaction hash bound into hybrid PQ mint proofs.
    pub fn pq_mint_tx_hash(env: Env, to: Address, amount: i128) -> BytesN<32> {
        let payload = (
            symbol_short!("pq_mint"),
            env.current_contract_address(),
            to,
            amount,
        )
            .to_xdr(&env);
        env.crypto().sha256(&payload).into()
    }

    /// High-value mint gated by hybrid Ed25519 + off-chain ML-DSA oracle attestation.
    pub fn mint_with_pq_auth(
        env: Env,
        admin: Address,
        to: Address,
        amount: i128,
        pq_proof: HybridPqProof,
    ) {
        let tx_hash = Self::pq_mint_tx_hash(env.clone(), to.clone(), amount);
        post_quantum::verify_hybrid_pq_auth(&env, &tx_hash, &pq_proof)
            .unwrap_or_else(|e| Self::panic_pq_error(&env, e));
        Self::mint(env, admin, to, amount);
    }

    fn panic_pq_error(env: &Env, err: MlDsaError) -> ! {
        match err {
            MlDsaError::AttestationExpired => panic_with_error!(env, Error::PqAttestationExpired),
            MlDsaError::NonceAlreadyUsed => panic_with_error!(env, Error::PqReplayDetected),
            MlDsaError::NativeHostVerifyUnavailable => {
                panic_with_error!(env, Error::PqNativeVerifyUnavailable)
            }
            _ => panic_with_error!(env, Error::PqAuthFailed),
        }
    }

    pub fn burn(env: Env, from: Address, amount: i128) {
        multi_class::require_single_class(&env);
        Self::require_active(&env);
        from.require_auth();
        Self::require_not_locked(&env, &from);
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }

        let from_balance = Self::balance(env.clone(), from.clone());
        if from_balance < amount {
            panic_with_error!(env, Error::InsufficientBalance);
        }
        if clawback::available_balance(&env, &from, from_balance) < amount {
            panic_with_error!(env, Error::BalanceFrozen);
        }
        stock_split::set_balance(&env, &from.clone(), from_balance - amount);

        let total_supply: i128 = env
            .storage()
            .instance()
            .get(&DataKey::TotalSupply)
            .unwrap_or(0);
        // `from_balance >= amount` is checked above, which is enough *only* while
        // the invariant `balance <= total_supply` holds. Checked explicitly so
        // that a supply/balance divergence can never underflow into a trap.
        let new_total = total_supply
            .checked_sub(amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage()
            .instance()
            .set(&DataKey::TotalSupply, &new_total);

        env.events().publish((symbol_short!("burn"), from), amount);
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        stock_split::effective_balance(&env, &id)
    }

    // ---- Issue #542: Partial Court-Order Freeze & Dual-Control Clawback ----

    /// Freeze (or update) `frozen_amount` of `account`'s balance under a court
    /// order (`case_id_hash`). Only `balance - frozen_amount` remains
    /// transferable, while `balance(account)` is unchanged so dividend
    /// eligibility on frozen shares is preserved.
    pub fn freeze_partial(
        env: Env,
        admin: Address,
        account: Address,
        frozen_amount: i128,
        case_id_hash: BytesN<32>,
    ) {
        multi_class::require_single_class(&env);
        Self::require_admin(&env, &admin);
        let bal = Self::balance(env.clone(), account.clone());
        clawback::freeze_partial(&env, &account, frozen_amount, case_id_hash, bal);
    }

    pub fn frozen_balance(env: Env, account: Address) -> i128 {
        clawback::frozen_balance(&env, &account)
    }

    pub fn available_balance(env: Env, account: Address) -> i128 {
        let bal = Self::balance(env.clone(), account.clone());
        clawback::available_balance(&env, &account, bal)
    }

    pub fn get_freeze_record(env: Env, account: Address) -> Option<PartialFreezeRecord> {
        clawback::get_freeze_record(&env, &account)
    }

    /// Configure the governance guardian and mandatory dispute timelock window
    /// for forced regulatory clawbacks.
    pub fn configure_clawback(
        env: Env,
        admin: Address,
        governance_guardian: Address,
        dispute_timelock_ledgers: u32,
    ) {
        Self::require_admin(&env, &admin);
        clawback::configure_clawback(&env, governance_guardian, dispute_timelock_ledgers);
    }

    pub fn get_clawback_config(env: Env) -> Option<ClawbackConfig> {
        clawback::get_config(&env)
    }

    /// Step 1 of dual-control clawback: issuer admin proposes a forced transfer
    /// tied to an off-chain `legal_order_cid`.
    pub fn propose_clawback(
        env: Env,
        admin: Address,
        from: Address,
        to: Address,
        amount: i128,
        legal_order_cid: String,
    ) -> u64 {
        multi_class::require_single_class(&env);
        Self::require_admin(&env, &admin);
        Self::require_active(&env);
        let from_bal = Self::balance(env.clone(), from.clone());
        clawback::propose_clawback(&env, &admin, from, to, amount, legal_order_cid, from_bal)
    }

    /// Step 2 of dual-control clawback: governance guardian approves the
    /// proposal, starting the mandatory dispute timelock window.
    pub fn approve_clawback(env: Env, guardian: Address, proposal_id: u64) {
        Self::require_active(&env);
        clawback::approve_clawback(&env, &guardian, proposal_id);
    }

    /// Cancel a pending or approved clawback during the dispute window.
    pub fn cancel_clawback(env: Env, caller: Address, proposal_id: u64) {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, Error::Unauthorized));
        clawback::cancel_clawback(&env, &caller, &admin, proposal_id);
    }

    /// Step 3 of dual-control clawback: execute the forced transfer once
    /// guardian-approved and the dispute timelock window has elapsed.
    pub fn execute_clawback(env: Env, caller: Address, proposal_id: u64) {
        multi_class::require_single_class(&env);
        Self::require_active(&env);
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, Error::Unauthorized));
        clawback::execute_clawback(&env, &caller, &admin, proposal_id);
    }

    pub fn get_clawback_proposal(env: Env, proposal_id: u64) -> Option<ClawbackProposal> {
        clawback::get_proposal(&env, proposal_id)
    }


    /// Issue #90 - execute a forward (`num > den`) or reverse (`num < den`)
    /// split. Balances settle lazily; supply is the sum of individually
    /// rounded balances, scanning holders and pending history. Admin-authenticated.
    pub fn execute_share_split(
        env: Env,
        admin: Address,
        ratio_numerator: u32,
        ratio_denominator: u32,
    ) {
        Self::require_admin(&env, &admin);
        multi_class::require_single_class(&env);
        Self::require_active(&env);
        Self::require_not_paused(&env);
        stock_split::execute(&env, ratio_numerator, ratio_denominator);
    }

    /// Configure the stablecoin used for liquidation proceeds.
    pub fn set_liquidation_stablecoin(env: Env, admin: Address, stablecoin: Address) {
        Self::require_admin(&env, &admin);
        Self::require_active(&env);
        emergency::require_no_vault(&env);
        env.storage()
            .instance()
            .set(&DataKey::Stablecoin, &stablecoin);
    }

    /// Deposit the cash proceeds from an asset sale and permanently close the
    /// secondary market. The stablecoin must already have been transferred to
    /// this contract by the administrator.
    pub fn deposit_liquidation_proceeds(env: Env, admin: Address, stablecoin_amount: i128) {
        Self::require_admin(&env, &admin);
        Self::require_active(&env);
        emergency::require_no_vault(&env);
        if stablecoin_amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        if !env.storage().instance().has(&DataKey::Stablecoin) {
            panic_with_error!(env, Error::StablecoinNotConfigured);
        }
        let supply = Self::total_supply(env.clone());
        if supply <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        let stablecoin: Address = env.storage().instance().get(&DataKey::Stablecoin).unwrap();
        if soroban_sdk::token::Client::new(&env, &stablecoin)
            .balance(&env.current_contract_address())
            < stablecoin_amount
        {
            panic_with_error!(env, Error::InsufficientBalance);
        }
        env.storage()
            .instance()
            .set(&DataKey::LiquidationSupply, &supply);
        env.storage()
            .instance()
            .set(&DataKey::LiquidationProceeds, &stablecoin_amount);
        env.storage()
            .instance()
            .set(&DataKey::AssetStatus, &AssetStatus::Liquidated);
        env.events()
            .publish((symbol_short!("liquidate"),), stablecoin_amount);
    }

    /// Burn asset tokens and pay the holder's pro-rata share of the deposited
    /// proceeds. Transfers and minting are disabled after liquidation.
    pub fn redeem_liquidation_proceeds(env: Env, holder: Address, token_amount: i128) -> i128 {
        emergency::require_no_vault(&env);
        multi_class::require_single_class(&env);
        holder.require_auth();
        if Self::status(env.clone()) != AssetStatus::Liquidated {
            panic_with_error!(env, Error::NotLiquidated);
        }
        if token_amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        let balance = Self::balance(env.clone(), holder.clone());
        let redeemed: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::Redeemed(holder.clone()))
            .unwrap_or(0);
        if balance < token_amount {
            panic_with_error!(env, Error::InsufficientBalance);
        }
        let supply: i128 = env
            .storage()
            .instance()
            .get(&DataKey::LiquidationSupply)
            .unwrap();
        let proceeds: i128 = env
            .storage()
            .instance()
            .get(&DataKey::LiquidationProceeds)
            .unwrap();
        let new_redeemed = redeemed
            .checked_add(token_amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        let payout = emergency::pro_rata(&env, new_redeemed, proceeds, supply)
            - emergency::pro_rata(&env, redeemed, proceeds, supply);
        stock_split::set_balance(&env, &holder.clone(), balance - token_amount);
        env.storage()
            .persistent()
            .set(&DataKey::Redeemed(holder.clone()), &new_redeemed);
        let total = Self::total_supply(env.clone());
        env.storage()
            .instance()
            .set(&DataKey::TotalSupply, &(total - token_amount));
        let stablecoin: Address = env.storage().instance().get(&DataKey::Stablecoin).unwrap();
        let args: Vec<Val> =
            (env.current_contract_address(), holder.clone(), payout).into_val(&env);
        env.invoke_contract::<()>(&stablecoin, &Symbol::new(&env, "transfer"), args);
        env.events()
            .publish((symbol_short!("redeem"), holder), (token_amount, payout));
        payout
    }

    pub fn status(env: Env) -> AssetStatus {
        env.storage()
            .instance()
            .get(&DataKey::AssetStatus)
            .unwrap_or(AssetStatus::Active)
    }

    /// Issue #90 - cumulative split multiplier as `(numerator, denominator)`.
    pub fn split_multiplier(env: Env) -> (u128, u128) {
        stock_split::multiplier(&env)
    }

    /// Issue #90 - number of splits executed so far.
    pub fn split_count(env: Env) -> u32 {
        stock_split::split_count(&env)
    }

    pub fn total_supply(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::TotalSupply)
            .unwrap_or(0)
    }

    pub fn pause(env: Env, admin: Address) {
        Self::require_admin(&env, &admin);
        env.storage().instance().set(&DataKey::Paused, &true);
        env.events().publish((symbol_short!("pause"),), admin);
    }

    pub fn unpause(env: Env, admin: Address) {
        Self::require_admin(&env, &admin);
        env.storage().instance().set(&DataKey::Paused, &false);
        env.events().publish((symbol_short!("unpause"),), admin);
    }

    pub fn update_valuation(env: Env, admin: Address, new_valuation: i128) {
        Self::require_admin(&env, &admin);
        if new_valuation < 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        env.storage()
            .instance()
            .set(&DataKey::Valuation, &new_valuation);
        env.events()
            .publish((symbol_short!("valuation"),), new_valuation);
    }

    pub fn set_compliance(env: Env, admin: Address, compliance: Address) {
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .set(&DataKey::Compliance, &compliance);
        env.events()
            .publish((symbol_short!("setcomp"),), compliance);
    }

    /// Issue #10 — set (or clear, with `unlock_ledger = 0`) the holding-period
    /// lockup for `holder`. Admin-authenticated. Used both to impose a
    /// regulatory-exemption holding period (e.g. a 12-month lockup) and, by
    /// setting `unlock_ledger` back to `0` or to an earlier ledger, to grant
    /// a partial/early release under a court order or approved exemption.
    /// Does not affect `mint` or `initialize`.
    pub fn set_lockup(env: Env, admin: Address, holder: Address, unlock_ledger: u32) {
        Self::require_admin(&env, &admin);
        env.storage()
            .persistent()
            .set(&DataKey::Lockup(holder.clone()), &unlock_ledger);
        env.events()
            .publish((symbol_short!("lockup"), holder), unlock_ledger);
    }

    /// The ledger sequence at/after which `holder` may transfer or burn.
    /// `0` means no lockup is in effect.
    pub fn get_lockup(env: Env, holder: Address) -> u32 {
        env.storage()
            .persistent()
            .get(&DataKey::Lockup(holder))
            .unwrap_or(0)
    }

    pub fn get_metadata(env: Env) -> AssetMetadata {
        AssetMetadata {
            name: env.storage().instance().get(&DataKey::Name).unwrap(),
            symbol: env.storage().instance().get(&DataKey::Symbol).unwrap(),
            asset_type: env.storage().instance().get(&DataKey::AssetType).unwrap(),
            total_supply: env.storage().instance().get(&DataKey::TotalSupply).unwrap(),
            decimals: env.storage().instance().get(&DataKey::Decimals).unwrap(),
            admin: env.storage().instance().get(&DataKey::Admin).unwrap(),
            compliance_contract: env.storage().instance().get(&DataKey::Compliance).unwrap(),
            asset_description: env.storage().instance().get(&DataKey::Description).unwrap(),
            valuation: env.storage().instance().get(&DataKey::Valuation).unwrap(),
            paused: env.storage().instance().get(&DataKey::Paused).unwrap(),
        }
    }

    /// Current contract ABI version, polled by the off-chain indexer.
    pub fn version(_env: Env) -> u64 {
        1
    }

    /// Issue #12 — on-chain clawback engine.
    ///
    /// Deliberately implemented as a standalone path, NOT on top of
    /// `transfer`: a clawback is an admin-only, legally-authorized recovery
    /// mechanism (court order, lost-key recovery, regulatory enforcement)
    /// that must be able to succeed precisely when the holder cannot or
    /// will not cooperate — for example, their address has since been
    /// suspended in compliance, or they refuse to sign. Routing this
    /// through `transfer` would force it through `from.require_auth()` and
    /// the sender-compliance check, which are exactly the two things a
    /// clawback needs to bypass. It still validates the source balance
    /// (reusing `Error::InsufficientBalance`, since the failure mode is
    /// identical to a transfer's — see the PR description for why a new
    /// error code was not added here), and emits a dedicated `clawback`
    /// event so the recovery is fully auditable on-chain. Total supply is
    /// unchanged: recovered units are credited to the administrator so
    /// every unit of supply remains backed by an account balance.
    pub fn clawback(env: Env, admin: Address, from: Address, amount: i128) {
        Self::require_admin(&env, &admin);
        multi_class::require_single_class(&env);
        Self::require_active(&env);
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }

        let from_balance = Self::balance(env.clone(), from.clone());
        if from_balance < amount {
            panic_with_error!(env, Error::InsufficientBalance);
        }
        if from != admin {
            let recovered = Self::balance(env.clone(), admin.clone())
                .checked_add(amount)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
            stock_split::set_balance(&env, &from, from_balance - amount);
            stock_split::set_balance(&env, &admin, recovered);
        }

        env.events()
            .publish((symbol_short!("clawback"), from), amount);
    }

    /// Issue #11 — migrate this contract to a new WASM build without losing
    /// storage. Reuses `Error::Unauthorized` (3), already the admin-mismatch
    /// error for every other admin-gated call on this contract; no new
    /// error code is needed.
    pub fn upgrade(env: Env, admin: Address, new_wasm_hash: BytesN<32>) {
        Self::require_admin(&env, &admin);
        Self::require_active(&env);
        emergency::require_no_vault(&env);
        tessera_common::upgrade(&env, new_wasm_hash);
    }

    // ---- internal ----

    fn require_transferable(env: &Env, from: &Address, to: &Address, amount: i128) {
        Self::require_not_paused(env);
        Self::require_active(env);
        Self::require_not_locked(env, from);
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }

        let compliance: Address = env.storage().instance().get(&DataKey::Compliance).unwrap();
        if !Self::compliance_allows(env, &compliance, from) {
            panic_with_error!(env, Error::SenderNotCompliant);
        }
        if !Self::compliance_allows(env, &compliance, to) {
            panic_with_error!(env, Error::RecipientNotCompliant);
        }
        if !Self::velocity_allows(env, &compliance, from, amount) {
            panic_with_error!(env, Error::VelocityExceeded);
        }
        if Self::board_approval_required(env, &compliance, amount) {
            panic_with_error!(env, Error::BoardApprovalRequired);
        }
    }

    /// Issue #478: asks the compliance contract whether `amount` needs board
    /// approval. A compliance contract deployed before #478 has no
    /// `requires_board_approval`; the failed call then means "no policy".
    fn board_approval_required(env: &Env, compliance: &Address, amount: i128) -> bool {
        let args: Vec<Val> = (env.current_contract_address(), amount).into_val(env);
        matches!(
            env.try_invoke_contract::<bool, soroban_sdk::Error>(
                compliance,
                &Symbol::new(env, "requires_board_approval"),
                args,
            ),
            Ok(Ok(true))
        )
    }

    fn execute_transfer(env: &Env, from: &Address, to: &Address, amount: i128) {
        let from_balance = Self::balance(env.clone(), from.clone());
        if from_balance < amount {
            panic_with_error!(env, Error::InsufficientBalance);
        }
        if clawback::available_balance(env, from, from_balance) < amount {
            panic_with_error!(env, Error::BalanceFrozen);
        }
        if from == to {
            env.events().publish(
                (symbol_short!("transfer"), from.clone(), to.clone()),
                amount,
            );
            return;
        }

        let to_balance = Self::balance(env.clone(), to.clone());
        let new_to_balance = to_balance
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));

        stock_split::set_balance(env, from, from_balance - amount);
        stock_split::set_balance(env, to, new_to_balance);

        env.events().publish(
            (symbol_short!("transfer"), from.clone(), to.clone()),
            amount,
        );
    }

    pub(crate) fn velocity_allows(
        env: &Env,
        compliance: &Address,
        from: &Address,
        amount: i128,
    ) -> bool {
        let jurisdiction = String::from_str(env, "");
        let args: Vec<Val> = (from.clone(), amount, jurisdiction).into_val(env);
        env.invoke_contract(compliance, &Symbol::new(env, "check_velocity"), args)
    }

    fn require_admin(env: &Env, admin: &Address) {
        let stored_admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, Error::Unauthorized));
        admin.require_auth();
        if admin != &stored_admin {
            panic_with_error!(env, Error::Unauthorized);
        }
    }

    fn require_not_paused(env: &Env) {
        let paused: bool = env
            .storage()
            .instance()
            .get(&DataKey::Paused)
            .unwrap_or(false);
        if paused {
            panic_with_error!(env, Error::Paused);
        }
    }

    fn require_active(env: &Env) {
        if Self::status(env.clone()) == AssetStatus::Liquidated {
            panic_with_error!(env, Error::AlreadyLiquidated);
        }
    }

    fn require_not_locked(env: &Env, holder: &Address) {
        let unlock_ledger: u32 = env
            .storage()
            .persistent()
            .get(&DataKey::Lockup(holder.clone()))
            .unwrap_or(0);
        if unlock_ledger != 0 && env.ledger().sequence() < unlock_ledger {
            panic_with_error!(env, Error::Locked);
        }
    }

    fn compliance_allows(env: &Env, compliance: &Address, who: &Address) -> bool {
        let args: Vec<Val> = (who.clone(),).into_val(env);
        env.invoke_contract(compliance, &Symbol::new(env, "is_allowed"), args)
    }
}
