//! Debt-token amortization ledger (tranche waterfall).
//!
//! Rewritten by the fuzzing work. Every defect below was reachable from a
//! public entry point with attacker-chosen arguments, and none of them
//! reported itself as an error — they either trapped, which is
//! indistinguishable from a genuine bug, or silently corrupted the ledger.
#![no_std]
pub mod interest_rate;
#[cfg(test)]
mod test;

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, Address,
    Env, Symbol,
};

/// Ordered by payment priority: a repayment is applied to `Senior` until it is
/// satisfied, then `Mezzanine`, then `Equity`.
#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tranche {
    Senior,
    Mezzanine,
    Equity,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuctionPhase {
    None = 0,
    Active = 1,
    Completed = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DutchAuction {
    pub start_price: i128,
    pub end_price: i128,
    pub start_time: u64,
    pub end_time: u64,
    pub collateral_held: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrancheMetadata {
    pub target_yield_bps: i128,
    pub attachment_point: i128,
    pub detachment_point: i128,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    ComplianceAddress,
    SeniorOwed,
    MezzanineOwed,
    EquityOwed,
    SeniorMetadata,
    MezzanineMetadata,
    EquityMetadata,
    DutchAuction,
    LastDelinquencyTime,
    GracePeriodLedgers,
    VaultsAddress,
}

/// Declared errors.
///
/// This contract previously had no `#[contracterror]` enum at all: every
/// rejection was a bare arithmetic-overflow `panic!` or an uncapped
/// subtraction, so a caller — and a fuzzer — could not tell a deliberate
/// refusal from a real bug.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    /// An amount that must be strictly positive was zero or negative.
    InvalidAmount = 4,
    /// Accruing would push a tranche past the `i128` ceiling.
    Overflow = 5,
    ComplianceCheckFailed = 6,
    AuctionNotActive = 7,
    AuctionAlreadyActive = 8,
    InvalidAuctionParams = 9,
    InsufficientCollateral = 10,
}

#[contract]
pub struct DebtTokenAmortization;

// These guards were referenced by the public entry points but missing from the
// source, which made the crate fail to compile and left `accrue_interest` and
// `trigger_default` callable by anyone (they are admin-gated per the module
// contract above). This is the bug the WASM-level fuzz harness surfaced.
impl DebtTokenAmortization {
    fn require_initialized(env: &Env) {
        if !env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::NotInitialized);
        }
    }

    fn require_admin(env: &Env, admin: &Address) {
        Self::require_initialized(env);
        let stored: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized));
        if stored != *admin {
            panic_with_error!(env, Error::Unauthorized);
        }
        admin.require_auth();
    }
}

#[contractimpl]
impl DebtTokenAmortization {
    /// Install the admin. Required before any ledger mutation, because
    /// `accrue_interest` and `trigger_default` are admin-gated and previously
    /// had no admin at all — anyone could inflate any tranche's debt.
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::AlreadyInitialized);
        }
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::SeniorOwed, &0i128);
        env.storage()
            .instance()
            .set(&DataKey::MezzanineOwed, &0i128);
        env.storage().instance().set(&DataKey::EquityOwed, &0i128);
    }

    /// Apply `amount` to the waterfall, paying `Senior` first, then `Mezzanine`,
    /// then `Equity`.
    ///
    /// Fixed here:
    ///
    /// * a non-positive `amount` is rejected. It used to be accepted, and a
    ///   negative amount *increased* every tranche's owed balance, because each
    ///   tranche was credited `owed - payment` with `payment` itself negative;
    /// * each tranche's payment is now capped at that tranche's own owed
    ///   balance. The `Equity` leg previously took the entire uncapped
    ///   remainder, so repaying more than was outstanding underflowed
    ///   `equity_owed - equity_payment` and trapped;
    /// * `i128::MIN` is rejected up front, so no leg can compute
    ///   `owed - i128::MIN`.
    ///
    /// Overpayment beyond the total outstanding is accepted and simply retires
    /// the whole ledger; the excess is not credited anywhere.
    pub fn deposit_repayment(env: Env, borrower: Address, amount: i128) {
        Self::require_initialized(&env);
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        borrower.require_auth();

        let mut remaining = amount;

        let senior_owed: i128 = env
            .storage()
            .instance()
            .get(&DataKey::SeniorOwed)
            .unwrap_or(0);
        let senior_payment = if remaining > senior_owed {
            senior_owed
        } else {
            remaining
        };
        remaining -= senior_payment;
        env.storage()
            .instance()
            .set(&DataKey::SeniorOwed, &(senior_owed - senior_payment));
        if senior_payment > 0 {
            env.events().publish(
                (Symbol::new(&env, "repayment"), Tranche::Senior),
                senior_payment,
            );
        }

        let mezzanine_owed: i128 = env
            .storage()
            .instance()
            .get(&DataKey::MezzanineOwed)
            .unwrap_or(0);
        let mezzanine_payment = if remaining > mezzanine_owed {
            mezzanine_owed
        } else {
            remaining
        };
        remaining -= mezzanine_payment;
        env.storage().instance().set(
            &DataKey::MezzanineOwed,
            &(mezzanine_owed - mezzanine_payment),
        );
        if mezzanine_payment > 0 {
            env.events().publish(
                (Symbol::new(&env, "repayment"), Tranche::Mezzanine),
                mezzanine_payment,
            );
        }

        let equity_owed: i128 = env
            .storage()
            .instance()
            .get(&DataKey::EquityOwed)
            .unwrap_or(0);
        // Cap the final leg too. Without this, an overpayment underflowed
        // `equity_owed - equity_payment` and trapped in production.
        let equity_payment = remaining.min(equity_owed);
        env.storage()
            .instance()
            .set(&DataKey::EquityOwed, &(equity_owed - equity_payment));
        if equity_payment > 0 {
            env.events().publish(
                (Symbol::new(&env, "repayment"), Tranche::Equity),
                equity_payment,
            );
        }
    }

    pub fn accrue_interest(env: Env, admin: Address, tranche: Tranche, amount: i128) {
        Self::require_admin(&env, &admin);
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        let key = match tranche {
            Tranche::Senior => DataKey::SeniorOwed,
            Tranche::Mezzanine => DataKey::MezzanineOwed,
            Tranche::Equity => DataKey::EquityOwed,
        };
        let owed: i128 = env.storage().instance().get(&key).unwrap_or(0);
        let next = owed
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage().instance().set(&key, &next);
        env.events()
            .publish((Symbol::new(&env, "interest_accrued"), tranche), amount);
    }

    /// Issue #85: set kinked-curve parameters (first caller becomes rate admin).
    pub fn set_rate_params(env: Env, admin: Address, params: interest_rate::RateParams) {
        interest_rate::do_set_rate_params(&env, admin, params);
    }

    pub fn get_rate_params(env: Env) -> interest_rate::RateParams {
        interest_rate::get_params(&env)
    }

    /// Annual borrow rate (WAD) for the given pool balances.
    pub fn current_borrow_rate(env: Env, borrowed: i128, available: i128) -> i128 {
        let u = interest_rate::utilization(&env, borrowed, available);
        interest_rate::borrow_rate(&env, &interest_rate::get_params(&env), u)
    }

    /// Pool utilization (WAD).
    pub fn pool_utilization(env: Env, borrowed: i128, available: i128) -> i128 {
        interest_rate::utilization(&env, borrowed, available)
    }

    /// Accrue the WAD borrow index to the current ledger time; returns it.
    pub fn accrue_rate_index(env: Env, borrowed: i128, available: i128) -> i128 {
        interest_rate::do_accrue_index(&env, borrowed, available)
    }

    pub fn trigger_default(env: Env, admin: Address) {
        Self::require_admin(&env, &admin);
        env.events()
            .publish((Symbol::new(&env, "default_triggered"),), ());
    }

    // ---- Views used by integrators and the fuzz/proptest oracles ---------
    pub fn senior_owed(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::SeniorOwed)
            .unwrap_or(0)
    }

    pub fn mezzanine_owed(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::MezzanineOwed)
            .unwrap_or(0)
    }

    pub fn equity_owed(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::EquityOwed)
            .unwrap_or(0)
    }

    pub fn total_owed(env: Env) -> i128 {
        Self::senior_owed(env.clone())
            .saturating_add(Self::mezzanine_owed(env.clone()))
            .saturating_add(Self::equity_owed(env))
    }

    // ---- Tranche metadata configuration ----
    pub fn set_tranche_metadata(
        env: Env,
        admin: Address,
        tranche: Tranche,
        target_yield_bps: i128,
        attachment_point: i128,
        detachment_point: i128,
    ) {
        Self::require_admin(&env, &admin);
        let metadata = TrancheMetadata {
            target_yield_bps,
            attachment_point,
            detachment_point,
        };
        let key = match tranche {
            Tranche::Senior => DataKey::SeniorMetadata,
            Tranche::Mezzanine => DataKey::MezzanineMetadata,
            Tranche::Equity => DataKey::EquityMetadata,
        };
        env.storage().instance().set(&key, &metadata);
        env.events()
            .publish((Symbol::new(&env, "tranche_metadata_set"), tranche), ());
    }

    pub fn get_tranche_metadata(env: Env, tranche: Tranche) -> Option<TrancheMetadata> {
        let key = match tranche {
            Tranche::Senior => DataKey::SeniorMetadata,
            Tranche::Mezzanine => DataKey::MezzanineMetadata,
            Tranche::Equity => DataKey::EquityMetadata,
        };
        env.storage().instance().get(&key)
    }

    // ---- Dutch auction for distressed debt sale ----
    pub fn start_dutch_auction(
        env: Env,
        admin: Address,
        start_price: i128,
        end_price: i128,
        duration_seconds: u64,
        collateral: i128,
    ) {
        Self::require_admin(&env, &admin);
        if start_price <= 0 || end_price < 0 || duration_seconds == 0 || collateral <= 0 {
            panic_with_error!(env, Error::InvalidAuctionParams);
        }

        let current_auction: Option<DutchAuction> = env.storage().instance().get(&DataKey::DutchAuction);
        if current_auction.is_some() {
            panic_with_error!(env, Error::AuctionAlreadyActive);
        }

        let now = env.ledger().timestamp();
        let auction = DutchAuction {
            start_price,
            end_price,
            start_time: now,
            end_time: now.saturating_add(duration_seconds),
            collateral_held: collateral,
        };

        env.storage().instance().set(&DataKey::DutchAuction, &auction);
        env.events()
            .publish((Symbol::new(&env, "auction_started"),), (start_price, end_price, duration_seconds));
    }

    pub fn get_auction_price(env: Env) -> Option<i128> {
        let auction: Option<DutchAuction> = env.storage().instance().get(&DataKey::DutchAuction);
        auction.and_then(|a| {
            let now = env.ledger().timestamp();
            if now > a.end_time {
                None
            } else if now < a.start_time {
                Some(a.start_price)
            } else {
                let elapsed = now.saturating_sub(a.start_time);
                let duration = a.end_time.saturating_sub(a.start_time);
                if duration == 0 {
                    Some(a.end_price)
                } else {
                    let price_range = a.start_price.saturating_sub(a.end_price);
                    let price_decay = (price_range as u128)
                        .saturating_mul(elapsed as u128)
                        .saturating_div(duration as u128) as i128;
                    Some(a.start_price.saturating_sub(price_decay))
                }
            }
        })
    }

    pub fn complete_dutch_auction(env: Env, admin: Address) {
        Self::require_admin(&env, &admin);
        let auction: Option<DutchAuction> = env.storage().instance().get(&DataKey::DutchAuction);
        if auction.is_none() {
            panic_with_error!(env, Error::AuctionNotActive);
        }
        env.storage().instance().remove(&DataKey::DutchAuction);
        env.events()
            .publish((Symbol::new(&env, "auction_completed"),), ());
    }

    // ---- Default trigger with delinquency tracking ----
    pub fn set_grace_period(env: Env, admin: Address, grace_period_ledgers: u32) {
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .set(&DataKey::GracePeriodLedgers, &grace_period_ledgers);
        env.events()
            .publish((Symbol::new(&env, "grace_period_set"),), grace_period_ledgers);
    }

    pub fn trigger_default_auction(
        env: Env,
        admin: Address,
        start_price: i128,
        end_price: i128,
        duration_seconds: u64,
    ) {
        Self::require_admin(&env, &admin);
        let total = Self::total_owed(env.clone());
        if total <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }

        let now = env.ledger().timestamp();
        env.storage()
            .instance()
            .set(&DataKey::LastDelinquencyTime, &now);

        Self::start_dutch_auction(env.clone(), admin, start_price, end_price, duration_seconds, total);
        env.events()
            .publish((Symbol::new(&env, "default_auction_triggered"),), ());
    }

    // ---- Compliance checking for tranche transfers ----
    pub fn set_compliance_contract(env: Env, admin: Address, compliance: Address) {
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .set(&DataKey::ComplianceAddress, &compliance);
        env.events()
            .publish((Symbol::new(&env, "compliance_contract_set"),), ());
    }

    pub fn verify_tranche_transfer_allowed(
        env: Env,
        from: Address,
        to: Address,
        _tranche: Tranche,
    ) -> bool {
        let compliance: Option<Address> = env.storage().instance().get(&DataKey::ComplianceAddress);
        if let Some(comp) = compliance {
            // Both parties must be approved by the compliance contract.
            let allowed = |who: &Address| -> bool {
                let args: soroban_sdk::Vec<soroban_sdk::Val> = soroban_sdk::IntoVal::into_val(&(who.clone(),), &env);
                env.invoke_contract(&comp, &Symbol::new(&env, "is_allowed"), args)
            };
            allowed(&from) && allowed(&to)
        } else {
            true
        }
    }

    pub fn set_vaults_address(env: Env, admin: Address, vaults: Address) {
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .set(&DataKey::VaultsAddress, &vaults);
        env.events()
            .publish((Symbol::new(&env, "vaults_address_set"),), ());
    }
}
