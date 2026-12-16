//! Cap-table snapshot & Merkle proof verification contract (issue #13).
//!
//! This is new functionality, not a reconstruction of an already-deployed
//! contract — there is no `cap-table` entry among the four documented,
//! deployed contracts. It exists so distributing dividends (or otherwise
//! proving a holder's balance) to thousands of holders doesn't require
//! putting every holder's balance on-chain: an admin periodically publishes
//! a Merkle root committing to the full holder set for an asset token, and
//! any holder can then prove their balance against that root with an
//! `O(log n)`-sized proof instead of an on-chain enumeration.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, token,
    xdr::ToXdr, Address, Bytes, BytesN, Env, Symbol, Vec,
};

#[contracttype]
#[derive(Clone)]
pub struct Snapshot {
    pub id: u64,
    pub asset_token: Address,
    pub merkle_root: BytesN<32>,
    pub ledger: u32,
    pub total_holders: u32,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    SnapshotNotFound = 4,
    UnauthorizedRegistrar = 5,
    InvalidAmount = 6,
    InvalidSplitRatio = 7,
    InsufficientCashPool = 8,
    UsdcTokenNotConfigured = 9,
    TreasuryNotConfigured = 10,
    InstrumentNotFound = 11,
    InstrumentAlreadyConverted = 12,
    InstrumentMatured = 13,
    InvalidDiscount = 14,
    InvalidPrice = 15,
    Overflow = 16,
    SupplyMismatch = 17,
}

#[derive(Clone)]
#[contracttype]
enum DataKey {
    Admin,
    NextId,
    Snapshot(u64),
    DripRegistrar,
    DripAcquisition(Address, Address),
    Acquisitions(Address, Address),
    Affiliate(Address, Address),
    DailyVolume(Address, u32),
    ShareBalance(Address, Address),
    HolderCount(Address),
    HolderAt(Address, u32),
    HolderIndexed(Address, Address),
    TotalShares(Address),
    UsdcToken(Address),
    Treasury(Address),
    CashInLieuPool(Address),
    NextInstrumentId,
    Convertible(u64),
}

/// Ledgers per day at the Stellar close time of ~5 s per ledger.
pub const LEDGERS_PER_DAY: u32 = 17_280;
/// Rule 144 minimum holding period for non-affiliates: 12 months (365 days).
pub const RULE144_HOLDING_LEDGERS: u32 = 365 * LEDGERS_PER_DAY;
/// Rolling window used for average daily trading volume (ADTV).
pub const ADTV_WINDOW_DAYS: u32 = 90;
/// Fixed-point precision scale for price-per-share (10^7, matching Stellar 7 decimals).
pub const PPS_SCALE: i128 = 10_000_000;
/// Basis points denominator (100% = 10_000 bps).
pub const BPS_DENOMINATOR: i128 = 10_000;

/// Fractional-dust settlement strategy for reverse stock splits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[contracttype]
pub enum RoundingMode {
    /// Pay fractional sub-unit remainders out of the funded USDC cash-in-lieu pool.
    CashInLieu,
    /// Round every positive fractional balance up to the next whole share.
    RoundUp,
    /// Aggregate all fractional sub-unit remainders and credit whole dust shares to treasury.
    TruncateToTreasury,
}

/// Summary of an executed reverse stock split.
#[derive(Clone, Debug, Eq, PartialEq)]
#[contracttype]
pub struct ReverseSplitResult {
    pub asset_token: Address,
    pub ratio_num: u32,
    pub ratio_den: u32,
    pub rounding_mode: RoundingMode,
    pub pre_split_supply: i128,
    pub post_split_supply: i128,
    pub total_cash_paid: i128,
    pub treasury_dust_shares: i128,
    pub extinguished_dust_num: i128,
    pub holders_affected: u32,
}

/// Fixed-point rounding direction for SAFE / convertible note share issuance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[contracttype]
pub enum ConversionRounding {
    Floor,
    Ceil,
}

/// On-chain SAFE or convertible note recorded on the cap table.
#[derive(Clone, Debug, Eq, PartialEq)]
#[contracttype]
pub struct ConvertibleInstrument {
    pub id: u64,
    pub asset_token: Address,
    pub holder: Address,
    pub principal: i128,
    pub valuation_cap: i128,
    pub discount_bps: u32,
    pub maturity_ledger: u32,
    pub converted: bool,
    pub conversion_shares: i128,
}

/// Output of converting a SAFE / convertible note at a priced round.
#[derive(Clone, Debug, Eq, PartialEq)]
#[contracttype]
pub struct ConversionResult {
    pub id: u64,
    pub asset_token: Address,
    pub holder: Address,
    pub effective_pps: i128,
    pub shares_issued: i128,
    pub new_total_shares: i128,
}

/// Restriction regime under which a lot was acquired.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[contracttype]
pub enum RestrictionType {
    Rule144,
    RegS,
    RegD,
}

/// One acquisition lot: `amount` units acquired at `acquisition_ledger`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[contracttype]
pub struct Acquisition {
    pub amount: i128,
    pub acquisition_ledger: u32,
    pub restriction: RestrictionType,
}

/// Signed-off Rule 144 status for one holder, for submission to the transfer agent.
#[derive(Clone, Debug, Eq, PartialEq)]
#[contracttype]
pub struct Rule144Attestation {
    pub asset_token: Address,
    pub holder: Address,
    pub ledger: u32,
    pub affiliate: bool,
    pub aged_amount: i128,
    pub adtv: i128,
    pub freely_tradeable: bool,
}

#[contract]
pub struct CapTableContract;

#[contractimpl]
impl CapTableContract {
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::AlreadyInitialized);
        }
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::NextId, &0u64);
    }

    /// Record a new cap-table snapshot for `asset_token`: `merkle_root`
    /// commits (via [`Self::verify_holder`]) to every holder's balance at
    /// the current ledger.
    pub fn submit_snapshot(
        env: Env,
        admin: Address,
        asset_token: Address,
        merkle_root: BytesN<32>,
        total_holders: u32,
    ) -> u64 {
        Self::require_admin(&env, &admin);

        let id: u64 = env.storage().instance().get(&DataKey::NextId).unwrap();
        env.storage().instance().set(&DataKey::NextId, &(id + 1));

        let snapshot = Snapshot {
            id,
            asset_token: asset_token.clone(),
            merkle_root,
            ledger: env.ledger().sequence(),
            total_holders,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Snapshot(id), &snapshot);

        env.events()
            .publish((symbol_short!("snapshot"), admin), (id, asset_token));
        id
    }

    pub fn get_snapshot(env: Env, id: u64) -> Snapshot {
        env.storage()
            .persistent()
            .get(&DataKey::Snapshot(id))
            .unwrap_or_else(|| panic_with_error!(env, Error::SnapshotNotFound))
    }

    /// Set the dividend contract allowed to record completed DRIP purchases.
    pub fn set_drip_registrar(env: Env, admin: Address, registrar: Address) {
        Self::require_admin(&env, &admin);
        env.storage()
            .instance()
            .set(&DataKey::DripRegistrar, &registrar);
        env.events()
            .publish((symbol_short!("dripreg"), admin), registrar);
    }

    /// Record asset tokens delivered to a holder by a DRIP swap. This is a
    /// cumulative audit ledger; token balances remain authoritative. The
    /// configured dividend contract is the only permitted caller.
    pub fn record_drip_acquisition(env: Env, asset_token: Address, holder: Address, amount: i128) {
        let registrar: Address = env
            .storage()
            .instance()
            .get(&DataKey::DripRegistrar)
            .unwrap_or_else(|| panic_with_error!(env, Error::UnauthorizedRegistrar));
        registrar.require_auth();
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        let key = DataKey::DripAcquisition(asset_token.clone(), holder.clone());
        let old: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let new = old
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::InvalidAmount));
        env.storage().persistent().set(&key, &new);
        env.events().publish(
            (symbol_short!("dripbuy"), asset_token, holder),
            (amount, new),
        );
    }

    pub fn drip_acquisitions(env: Env, asset_token: Address, holder: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::DripAcquisition(asset_token, holder))
            .unwrap_or(0)
    }

    /// Verify that `holder` held `balance` at `snapshot_id`'s recorded
    /// Merkle root.
    ///
    /// The leaf is `sha256(holder XDR bytes ++ balance big-endian bytes)`.
    /// The proof is then folded bottom-up to the root using SORTED-PAIR
    /// hashing at each level (`sha256(min(a, b) ++ max(a, b))`) rather than
    /// naive left/right concatenation, so a verifier does not need to also
    /// carry left/right-branch metadata, and the tree is not vulnerable to
    /// the classic ambiguous-ordering second-preimage trick. Returns
    /// `false` (never panics) for an unknown snapshot or a proof that
    /// doesn't fold to the stored root.
    pub fn verify_holder(
        env: Env,
        snapshot_id: u64,
        holder: Address,
        balance: i128,
        proof: Vec<BytesN<32>>,
    ) -> bool {
        let snapshot: Option<Snapshot> = env
            .storage()
            .persistent()
            .get(&DataKey::Snapshot(snapshot_id));
        let snapshot = match snapshot {
            Some(s) => s,
            None => return false,
        };

        let mut leaf_input = Bytes::new(&env);
        leaf_input.append(&holder.to_xdr(&env));
        leaf_input.append(&Bytes::from_array(&env, &balance.to_be_bytes()));
        let mut node: BytesN<32> = env.crypto().sha256(&leaf_input).into();

        for sibling in proof.iter() {
            node = Self::hash_pair(&env, &node, &sibling);
        }

        node == snapshot.merkle_root
    }

    /// Record an acquisition lot for `holder` (admin only).
    pub fn record_acquisition(
        env: Env,
        admin: Address,
        asset_token: Address,
        holder: Address,
        amount: i128,
        restriction: RestrictionType,
    ) {
        Self::require_admin(&env, &admin);
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        let key = DataKey::Acquisitions(asset_token, holder);
        let mut lots: Vec<Acquisition> = env.storage().persistent().get(&key).unwrap_or(Vec::new(&env));
        lots.push_back(Acquisition {
            amount,
            acquisition_ledger: env.ledger().sequence(),
            restriction,
        });
        env.storage().persistent().set(&key, &lots);
    }

    /// Set affiliate status for `holder` (admin only). Affiliate status is
    /// read on every call to [`Self::is_freely_tradeable`], so a change takes
    /// effect immediately; there is no cached result to invalidate.
    pub fn set_affiliate(env: Env, admin: Address, asset_token: Address, holder: Address, is_affiliate: bool) {
        Self::require_admin(&env, &admin);
        env.storage()
            .persistent()
            .set(&DataKey::Affiliate(asset_token.clone(), holder.clone()), &is_affiliate);
        env.events()
            .publish((symbol_short!("affil"), asset_token, holder), is_affiliate);
    }

    /// Add `amount` traded volume to the current day's bucket (admin only).
    pub fn record_volume(env: Env, admin: Address, asset_token: Address, amount: i128) {
        Self::require_admin(&env, &admin);
        if amount < 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        let day = env.ledger().sequence() / LEDGERS_PER_DAY;
        let key = DataKey::DailyVolume(asset_token, day);
        let old: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let new = old
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::InvalidAmount));
        env.storage().persistent().set(&key, &new);
    }

    /// Average daily trading volume over the last [`ADTV_WINDOW_DAYS`] days.
    pub fn adtv(env: Env, asset_token: Address) -> i128 {
        let today = env.ledger().sequence() / LEDGERS_PER_DAY;
        let mut total: i128 = 0;
        for offset in 0..ADTV_WINDOW_DAYS {
            if offset > today {
                break;
            }
            let day = today - offset;
            let v: i128 = env
                .storage()
                .persistent()
                .get(&DataKey::DailyVolume(asset_token.clone(), day))
                .unwrap_or(0);
            total = total.saturating_add(v);
        }
        total / i128::from(ADTV_WINDOW_DAYS)
    }

    /// Whether `holder` may sell `amount` units of `asset_token` now.
    ///
    /// Requires: the holder is not an affiliate; lots held at least
    /// [`RULE144_HOLDING_LEDGERS`] cover `amount`; and `amount` does not exceed
    /// ADTV.
    pub fn is_freely_tradeable(env: Env, asset_token: Address, holder: Address, amount: i128) -> bool {
        if amount <= 0 {
            return false;
        }
        let affiliate: bool = env
            .storage()
            .persistent()
            .get(&DataKey::Affiliate(asset_token.clone(), holder.clone()))
            .unwrap_or(false);
        if affiliate {
            return false;
        }
        let aged = Self::aged_amount(&env, &asset_token, &holder);
        let adtv = Self::adtv(env.clone(), asset_token);
        aged >= amount && amount <= adtv
    }

    /// Produce a Rule 144 attestation for `holder` (admin only). The returned
    /// struct is the payload brokers submit to the transfer agent; it is also
    /// published as an event so the attestation is verifiable from ledger history.
    pub fn generate_144_attestation(
        env: Env,
        admin: Address,
        asset_token: Address,
        holder: Address,
    ) -> Rule144Attestation {
        Self::require_admin(&env, &admin);
        let affiliate: bool = env
            .storage()
            .persistent()
            .get(&DataKey::Affiliate(asset_token.clone(), holder.clone()))
            .unwrap_or(false);
        let aged_amount = Self::aged_amount(&env, &asset_token, &holder);
        let adtv = Self::adtv(env.clone(), asset_token.clone());
        let attestation = Rule144Attestation {
            asset_token: asset_token.clone(),
            holder: holder.clone(),
            ledger: env.ledger().sequence(),
            affiliate,
            aged_amount,
            adtv,
            freely_tradeable: !affiliate && aged_amount > 0 && aged_amount <= adtv,
        };
        env.events().publish(
            (symbol_short!("r144att"), asset_token, holder),
            attestation.clone(),
        );
        attestation
    }

    /// Sum of lots held for at least the Rule 144 holding period.
    fn aged_amount(env: &Env, asset_token: &Address, holder: &Address) -> i128 {
        let lots: Vec<Acquisition> = env
            .storage()
            .persistent()
            .get(&DataKey::Acquisitions(asset_token.clone(), holder.clone()))
            .unwrap_or(Vec::new(env));
        let now = env.ledger().sequence();
        let mut total: i128 = 0;
        for lot in lots.iter() {
            if now.saturating_sub(lot.acquisition_ledger) >= RULE144_HOLDING_LEDGERS {
                total = total.saturating_add(lot.amount);
            }
        }
        total
    }

    /// Configure the USDC settlement token and treasury account used for
    /// reverse stock split fractional-dust settlement on `asset_token`.
    pub fn configure_split_settlement(
        env: Env,
        admin: Address,
        asset_token: Address,
        usdc_token: Address,
        treasury: Address,
    ) {
        Self::require_admin(&env, &admin);
        env.storage()
            .persistent()
            .set(&DataKey::UsdcToken(asset_token.clone()), &usdc_token);
        env.storage()
            .persistent()
            .set(&DataKey::Treasury(asset_token.clone()), &treasury);
        env.events().publish(
            (symbol_short!("splitcfg"), asset_token),
            (usdc_token, treasury),
        );
    }

    /// Deposit USDC into the cash-in-lieu payout pool for `asset_token`.
    pub fn fund_cash_in_lieu_pool(
        env: Env,
        funder: Address,
        asset_token: Address,
        amount: i128,
    ) -> i128 {
        funder.require_auth();
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        let usdc_token: Address = env
            .storage()
            .persistent()
            .get(&DataKey::UsdcToken(asset_token.clone()))
            .unwrap_or_else(|| panic_with_error!(env, Error::UsdcTokenNotConfigured));
        let token_client = token::Client::new(&env, &usdc_token);
        token_client.transfer(&funder, &env.current_contract_address(), &amount);

        let key = DataKey::CashInLieuPool(asset_token.clone());
        let old: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let new = old
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage().persistent().set(&key, &new);
        env.events().publish(
            (symbol_short!("cilfund"), asset_token, funder),
            (amount, new),
        );
        new
    }

    /// Available USDC balance in the cash-in-lieu payout pool for `asset_token`.
    pub fn cash_in_lieu_pool(env: Env, asset_token: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::CashInLieuPool(asset_token))
            .unwrap_or(0)
    }

    /// Set a holder's cap-table share balance for `asset_token` (admin only),
    /// maintaining exact `TotalShares` conservation.
    pub fn record_shareholding(
        env: Env,
        admin: Address,
        asset_token: Address,
        holder: Address,
        balance: i128,
    ) {
        Self::require_admin(&env, &admin);
        if balance < 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        Self::index_holder(&env, &asset_token, &holder);
        let bal_key = DataKey::ShareBalance(asset_token.clone(), holder.clone());
        let old_bal: i128 = env.storage().persistent().get(&bal_key).unwrap_or(0);
        let total_key = DataKey::TotalShares(asset_token.clone());
        let old_total: i128 = env.storage().persistent().get(&total_key).unwrap_or(0);
        let new_total = old_total
            .checked_sub(old_bal)
            .and_then(|v| v.checked_add(balance))
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage().persistent().set(&bal_key, &balance);
        env.storage().persistent().set(&total_key, &new_total);
    }

    /// Read a holder's cap-table share balance.
    pub fn get_shares(env: Env, asset_token: Address, holder: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::ShareBalance(asset_token, holder))
            .unwrap_or(0)
    }

    /// Total cap-table shares tracked for `asset_token`.
    pub fn total_shares(env: Env, asset_token: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::TotalShares(asset_token))
            .unwrap_or(0)
    }

    /// Number of indexed holders for `asset_token`.
    pub fn holder_count(env: Env, asset_token: Address) -> u32 {
        env.storage()
            .persistent()
            .get(&DataKey::HolderCount(asset_token))
            .unwrap_or(0)
    }

    /// Verify that the cap table's `total_shares` is bit-exact with
    /// `asset_token::total_supply()`.
    pub fn verify_supply_sync(env: Env, asset_token: Address) -> bool {
        let on_chain_supply: i128 = env.invoke_contract(
            &asset_token,
            &Symbol::new(&env, "total_supply"),
            Vec::new(&env),
        );
        on_chain_supply == Self::total_shares(env, asset_token)
    }

    /// Execute a reverse stock split (`ratio_num / ratio_den`, with
    /// `0 < ratio_num < ratio_den`) across all indexed holders of `asset_token`.
    ///
    /// Fractional sub-unit remainders are settled according to `rounding_mode`:
    /// - `CashInLieu`: floors each balance and automatically pays
    ///   `(remainder * price_per_post_split_share) / ratio_den` USDC from the
    ///   funded cash-in-lieu pool to each affected holder.
    /// - `RoundUp`: rounds every positive fractional balance up to the next
    ///   whole share (`ceil(balance * ratio_num / ratio_den)`).
    /// - `TruncateToTreasury`: floors each balance, aggregates all fractional
    ///   remainders across the cap table, and credits the resulting whole dust
    ///   shares (`sum(remainders) / ratio_den`) to the configured treasury.
    pub fn execute_reverse_split(
        env: Env,
        admin: Address,
        asset_token: Address,
        ratio_num: u32,
        ratio_den: u32,
        rounding_mode: RoundingMode,
        price_per_post_split_share: i128,
    ) -> ReverseSplitResult {
        Self::require_admin(&env, &admin);
        if ratio_num == 0 || ratio_den == 0 || ratio_num >= ratio_den {
            panic_with_error!(env, Error::InvalidSplitRatio);
        }

        let num = i128::from(ratio_num);
        let den = i128::from(ratio_den);

        let usdc_token: Option<Address> = env
            .storage()
            .persistent()
            .get(&DataKey::UsdcToken(asset_token.clone()));
        let treasury: Option<Address> = env
            .storage()
            .persistent()
            .get(&DataKey::Treasury(asset_token.clone()));

        if rounding_mode == RoundingMode::CashInLieu {
            if price_per_post_split_share <= 0 {
                panic_with_error!(env, Error::InvalidPrice);
            }
            if usdc_token.is_none() {
                panic_with_error!(env, Error::UsdcTokenNotConfigured);
            }
        }
        if rounding_mode == RoundingMode::TruncateToTreasury && treasury.is_none() {
            panic_with_error!(env, Error::TreasuryNotConfigured);
        }

        let pre_split_supply: i128 = env
            .storage()
            .persistent()
            .get(&DataKey::TotalShares(asset_token.clone()))
            .unwrap_or(0);
        let count: u32 = env
            .storage()
            .persistent()
            .get(&DataKey::HolderCount(asset_token.clone()))
            .unwrap_or(0);

        let mut post_split_supply: i128 = 0;
        let mut total_cash_paid: i128 = 0;
        let mut total_remainder_num: i128 = 0;
        let mut holders_affected: u32 = 0;

        let mut pool_remaining: i128 = if rounding_mode == RoundingMode::CashInLieu {
            env.storage()
                .persistent()
                .get(&DataKey::CashInLieuPool(asset_token.clone()))
                .unwrap_or(0)
        } else {
            0
        };

        for i in 0..count {
            let holder: Address = env
                .storage()
                .persistent()
                .get(&DataKey::HolderAt(asset_token.clone(), i))
                .unwrap();
            let bal_key = DataKey::ShareBalance(asset_token.clone(), holder.clone());
            let old_bal: i128 = env.storage().persistent().get(&bal_key).unwrap_or(0);
            if old_bal == 0 {
                continue;
            }
            holders_affected = holders_affected
                .checked_add(1)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));

            let scaled = old_bal
                .checked_mul(num)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
            let quotient = scaled / den;
            let remainder = scaled % den;

            let new_bal = match rounding_mode {
                RoundingMode::CashInLieu => {
                    if remainder > 0 {
                        let cash_payout = remainder
                            .checked_mul(price_per_post_split_share)
                            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow))
                            / den;
                        if cash_payout > 0 {
                            if pool_remaining < cash_payout {
                                panic_with_error!(env, Error::InsufficientCashPool);
                            }
                            pool_remaining -= cash_payout;
                            total_cash_paid = total_cash_paid
                                .checked_add(cash_payout)
                                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
                            let token_client =
                                token::Client::new(&env, usdc_token.as_ref().unwrap());
                            token_client.transfer(
                                &env.current_contract_address(),
                                &holder,
                                &cash_payout,
                            );
                        }
                    }
                    quotient
                }
                RoundingMode::RoundUp => {
                    if remainder > 0 {
                        quotient
                            .checked_add(1)
                            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow))
                    } else {
                        quotient
                    }
                }
                RoundingMode::TruncateToTreasury => {
                    total_remainder_num = total_remainder_num
                        .checked_add(remainder)
                        .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
                    quotient
                }
            };

            env.storage().persistent().set(&bal_key, &new_bal);
            post_split_supply = post_split_supply
                .checked_add(new_bal)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        }

        let mut treasury_dust_shares: i128 = 0;
        let mut extinguished_dust_num: i128 = 0;

        if rounding_mode == RoundingMode::CashInLieu {
            env.storage()
                .persistent()
                .set(&DataKey::CashInLieuPool(asset_token.clone()), &pool_remaining);
        } else if rounding_mode == RoundingMode::TruncateToTreasury {
            treasury_dust_shares = total_remainder_num / den;
            extinguished_dust_num = total_remainder_num % den;
            if treasury_dust_shares > 0 {
                let treas = treasury.unwrap();
                Self::index_holder(&env, &asset_token, &treas);
                let treas_key = DataKey::ShareBalance(asset_token.clone(), treas);
                let treas_bal: i128 = env.storage().persistent().get(&treas_key).unwrap_or(0);
                let updated_treas = treas_bal
                    .checked_add(treasury_dust_shares)
                    .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
                env.storage().persistent().set(&treas_key, &updated_treas);
                post_split_supply = post_split_supply
                    .checked_add(treasury_dust_shares)
                    .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
            }
        }

        env.storage()
            .persistent()
            .set(&DataKey::TotalShares(asset_token.clone()), &post_split_supply);

        let result = ReverseSplitResult {
            asset_token: asset_token.clone(),
            ratio_num,
            ratio_den,
            rounding_mode,
            pre_split_supply,
            post_split_supply,
            total_cash_paid,
            treasury_dust_shares,
            extinguished_dust_num,
            holders_affected,
        };
        env.events()
            .publish((symbol_short!("revsplit"), asset_token), result.clone());
        result
    }

    /// Issue a SAFE or convertible note recorded on the cap table (admin only).
    ///
    /// - `valuation_cap == 0` models an uncapped instrument.
    /// - `discount_bps` must be `< 10_000` (e.g. `2_000` = 20% discount).
    /// - `maturity_ledger == 0` models a perpetual SAFE without maturity.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_convertible(
        env: Env,
        admin: Address,
        asset_token: Address,
        holder: Address,
        principal: i128,
        valuation_cap: i128,
        discount_bps: u32,
        maturity_ledger: u32,
    ) -> u64 {
        Self::require_admin(&env, &admin);
        if principal <= 0 || valuation_cap < 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        if i128::from(discount_bps) >= BPS_DENOMINATOR {
            panic_with_error!(env, Error::InvalidDiscount);
        }

        let id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::NextInstrumentId)
            .unwrap_or(0);
        let next_id = id
            .checked_add(1)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage()
            .instance()
            .set(&DataKey::NextInstrumentId, &next_id);

        let instrument = ConvertibleInstrument {
            id,
            asset_token: asset_token.clone(),
            holder: holder.clone(),
            principal,
            valuation_cap,
            discount_bps,
            maturity_ledger,
            converted: false,
            conversion_shares: 0,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Convertible(id), &instrument);
        env.events().publish(
            (symbol_short!("conviss"), asset_token, holder),
            (id, principal, valuation_cap, discount_bps, maturity_ledger),
        );
        id
    }

    /// Fetch a convertible instrument by id.
    pub fn get_convertible(env: Env, id: u64) -> ConvertibleInstrument {
        env.storage()
            .persistent()
            .get(&DataKey::Convertible(id))
            .unwrap_or_else(|| panic_with_error!(env, Error::InstrumentNotFound))
    }

    /// Convert a SAFE or convertible note at a priced round (`priced_round_pps`
    /// scaled by [`PPS_SCALE`]) using exact fixed-point floor or ceil rules.
    ///
    /// The effective conversion price is `min(cap_pps, discount_pps)` where:
    /// - `discount_pps = priced_round_pps * (10_000 - discount_bps) / 10_000`
    /// - `cap_pps = valuation_cap * PPS_SCALE / pre_conversion_supply` (when
    ///   `valuation_cap > 0` and `pre_conversion_supply > 0`).
    ///
    /// Shares issued are `floor(principal * PPS_SCALE / effective_pps)` or
    /// `ceil(principal * PPS_SCALE / effective_pps)` and are added atomically
    /// to both the holder's balance and `TotalShares`.
    pub fn convert_instrument(
        env: Env,
        admin: Address,
        id: u64,
        priced_round_pps: i128,
        rounding: ConversionRounding,
    ) -> ConversionResult {
        Self::require_admin(&env, &admin);
        if priced_round_pps <= 0 {
            panic_with_error!(env, Error::InvalidPrice);
        }

        let mut instrument: ConvertibleInstrument = env
            .storage()
            .persistent()
            .get(&DataKey::Convertible(id))
            .unwrap_or_else(|| panic_with_error!(env, Error::InstrumentNotFound));

        if instrument.converted {
            panic_with_error!(env, Error::InstrumentAlreadyConverted);
        }
        if instrument.maturity_ledger > 0 && env.ledger().sequence() > instrument.maturity_ledger {
            panic_with_error!(env, Error::InstrumentMatured);
        }

        let discount_factor = BPS_DENOMINATOR - i128::from(instrument.discount_bps);
        let discount_pps = priced_round_pps
            .checked_mul(discount_factor)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow))
            / BPS_DENOMINATOR;
        if discount_pps <= 0 {
            panic_with_error!(env, Error::InvalidPrice);
        }

        let total_key = DataKey::TotalShares(instrument.asset_token.clone());
        let pre_supply: i128 = env.storage().persistent().get(&total_key).unwrap_or(0);

        let effective_pps = if instrument.valuation_cap > 0 && pre_supply > 0 {
            let cap_pps = instrument
                .valuation_cap
                .checked_mul(PPS_SCALE)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow))
                / pre_supply;
            if cap_pps > 0 && cap_pps < discount_pps {
                cap_pps
            } else {
                discount_pps
            }
        } else {
            discount_pps
        };

        let numerator = instrument
            .principal
            .checked_mul(PPS_SCALE)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));

        let shares_issued = match rounding {
            ConversionRounding::Floor => numerator / effective_pps,
            ConversionRounding::Ceil => {
                let rem = numerator % effective_pps;
                let base = numerator / effective_pps;
                if rem > 0 {
                    base.checked_add(1)
                        .unwrap_or_else(|| panic_with_error!(env, Error::Overflow))
                } else {
                    base
                }
            }
        };

        if shares_issued <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }

        Self::index_holder(&env, &instrument.asset_token, &instrument.holder);
        let bal_key = DataKey::ShareBalance(instrument.asset_token.clone(), instrument.holder.clone());
        let old_bal: i128 = env.storage().persistent().get(&bal_key).unwrap_or(0);
        let new_bal = old_bal
            .checked_add(shares_issued)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        let new_total = pre_supply
            .checked_add(shares_issued)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));

        env.storage().persistent().set(&bal_key, &new_bal);
        env.storage().persistent().set(&total_key, &new_total);

        instrument.converted = true;
        instrument.conversion_shares = shares_issued;
        env.storage()
            .persistent()
            .set(&DataKey::Convertible(id), &instrument);

        let result = ConversionResult {
            id,
            asset_token: instrument.asset_token.clone(),
            holder: instrument.holder.clone(),
            effective_pps,
            shares_issued,
            new_total_shares: new_total,
        };
        env.events().publish(
            (symbol_short!("convert"), instrument.asset_token, instrument.holder),
            result.clone(),
        );
        result
    }

    /// Current contract ABI version, polled by the off-chain indexer.
    pub fn version(_env: Env) -> u64 {
        1
    }

    // ---- internal ----

    fn index_holder(env: &Env, asset_token: &Address, holder: &Address) {
        let indexed_key = DataKey::HolderIndexed(asset_token.clone(), holder.clone());
        if !env.storage().persistent().has(&indexed_key) {
            let count_key = DataKey::HolderCount(asset_token.clone());
            let count: u32 = env.storage().persistent().get(&count_key).unwrap_or(0);
            let next = count
                .checked_add(1)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
            env.storage()
                .persistent()
                .set(&DataKey::HolderAt(asset_token.clone(), count), holder);
            env.storage().persistent().set(&indexed_key, &true);
            env.storage().persistent().set(&count_key, &next);
        }
    }

    fn require_admin(env: &Env, admin: &Address) {
        let stored_admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, Error::NotInitialized));
        admin.require_auth();
        if admin != &stored_admin {
            panic_with_error!(env, Error::Unauthorized);
        }
    }

    /// `sha256(min(a, b) ++ max(a, b))`, ordered by raw byte value so that
    /// the same pair of siblings always folds to the same parent regardless
    /// of which side of the tree each one came from.
    fn hash_pair(env: &Env, a: &BytesN<32>, b: &BytesN<32>) -> BytesN<32> {
        let (lo, hi) = if a.to_array() <= b.to_array() {
            (a, b)
        } else {
            (b, a)
        };
        let mut combined = Bytes::new(env);
        combined.append(&Bytes::from(lo.clone()));
        combined.append(&Bytes::from(hi.clone()));
        env.crypto().sha256(&combined).into()
    }
}

#[cfg(test)]
mod rule144_tests {
    use super::*;
    use soroban_sdk::{testutils::{Address as _, Ledger as _}, Env};

    fn setup() -> (Env, CapTableContractClient<'static>, Address, Address, Address) {
        let env = Env::default();
        env.mock_all_auths();
        let id = env.register(CapTableContract, ());
        let client = CapTableContractClient::new(&env, &id);
        let admin = Address::generate(&env);
        let asset = Address::generate(&env);
        let holder = Address::generate(&env);
        client.initialize(&admin);
        (env, client, admin, asset, holder)
    }

    #[test]
    fn purchase_then_wait_becomes_freely_tradeable() {
        let (env, client, admin, asset, holder) = setup();
        client.record_acquisition(&admin, &asset, &holder, &1_000, &RestrictionType::Rule144);
        assert!(!client.is_freely_tradeable(&asset, &holder, &1_000));

        env.ledger().with_mut(|l| l.sequence_number += RULE144_HOLDING_LEDGERS);
        client.record_volume(&admin, &asset, &(1_000 * i128::from(ADTV_WINDOW_DAYS)));
        assert!(client.is_freely_tradeable(&asset, &holder, &1_000));
        assert!(!client.is_freely_tradeable(&asset, &holder, &1_001));
    }

    #[test]
    fn affiliate_is_never_freely_tradeable_and_change_applies_immediately() {
        let (env, client, admin, asset, holder) = setup();
        client.record_acquisition(&admin, &asset, &holder, &500, &RestrictionType::RegD);
        env.ledger().with_mut(|l| l.sequence_number += RULE144_HOLDING_LEDGERS);
        client.record_volume(&admin, &asset, &(500 * i128::from(ADTV_WINDOW_DAYS)));
        assert!(client.is_freely_tradeable(&asset, &holder, &500));

        client.set_affiliate(&admin, &asset, &holder, &true);
        assert!(!client.is_freely_tradeable(&asset, &holder, &500));
    }

    #[test]
    fn attestation_reflects_current_state() {
        let (env, client, admin, asset, holder) = setup();
        client.record_acquisition(&admin, &asset, &holder, &200, &RestrictionType::Rule144);
        env.ledger().with_mut(|l| l.sequence_number += RULE144_HOLDING_LEDGERS);
        client.record_volume(&admin, &asset, &(200 * i128::from(ADTV_WINDOW_DAYS)));
        let att = client.generate_144_attestation(&admin, &asset, &holder);
        assert!(att.freely_tradeable);
        assert_eq!(att.aged_amount, 200);
        assert_eq!(att.adtv, 200);
        assert!(!att.affiliate);
    }
}

#[cfg(test)]
mod corporate_actions_tests {
    use super::*;
    use soroban_sdk::{
        contract, contractimpl,
        testutils::{Address as _, Ledger as _},
        token::{Client as TokenClient, StellarAssetClient},
        Env,
    };

    #[contract]
    struct MockAssetToken;

    #[contractimpl]
    impl MockAssetToken {
        pub fn set_supply(env: Env, supply: i128) {
            env.storage().instance().set(&symbol_short!("sup"), &supply);
        }

        pub fn total_supply(env: Env) -> i128 {
            env.storage().instance().get(&symbol_short!("sup")).unwrap_or(0)
        }
    }

    fn setup_full() -> (
        Env,
        CapTableContractClient<'static>,
        Address,
        Address,
        Address,
        Address,
        Address,
    ) {
        let env = Env::default();
        env.mock_all_auths();
        let cap_id = env.register(CapTableContract, ());
        let client = CapTableContractClient::new(&env, &cap_id);
        let admin = Address::generate(&env);
        let treasury = Address::generate(&env);
        let asset_id = env.register(MockAssetToken, ());
        let usdc_admin = Address::generate(&env);
        let usdc_id = env
            .register_stellar_asset_contract_v2(usdc_admin)
            .address();

        client.initialize(&admin);
        client.configure_split_settlement(&admin, &asset_id, &usdc_id, &treasury);

        (env, client, admin, asset_id, usdc_id, treasury, cap_id)
    }

    #[test]
    fn reverse_split_cash_in_lieu_pays_exact_usdc_and_conserves_supply() {
        let (env, client, admin, asset, usdc, _treasury, _cap_id) = setup_full();
        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let carol = Address::generate(&env);

        // 1-for-5 reverse split:
        // alice: 103 -> 20 shares, rem 3/5 of a post-split share
        // bob:   104 -> 20 shares, rem 4/5
        // carol: 100 -> 20 shares, rem 0
        client.record_shareholding(&admin, &asset, &alice, &103);
        client.record_shareholding(&admin, &asset, &bob, &104);
        client.record_shareholding(&admin, &asset, &carol, &100);
        assert_eq!(client.total_shares(&asset), 307);

        let usdc_sac = StellarAssetClient::new(&env, &usdc);
        let usdc_client = TokenClient::new(&env, &usdc);
        let funder = Address::generate(&env);
        usdc_sac.mint(&funder, &1_000_000);
        client.fund_cash_in_lieu_pool(&funder, &asset, &1_000_000);

        // Post-split share price = 500 USDC base units.
        // alice payout = 3 * 500 / 5 = 300
        // bob payout   = 4 * 500 / 5 = 400
        let res = client.execute_reverse_split(
            &admin,
            &asset,
            &1,
            &5,
            &RoundingMode::CashInLieu,
            &500,
        );

        assert_eq!(res.pre_split_supply, 307);
        assert_eq!(res.post_split_supply, 60);
        assert_eq!(res.total_cash_paid, 700);
        assert_eq!(client.get_shares(&asset, &alice), 20);
        assert_eq!(client.get_shares(&asset, &bob), 20);
        assert_eq!(client.get_shares(&asset, &carol), 20);
        assert_eq!(client.total_shares(&asset), 60);
        assert_eq!(usdc_client.balance(&alice), 300);
        assert_eq!(usdc_client.balance(&bob), 400);
        assert_eq!(usdc_client.balance(&carol), 0);
        assert_eq!(client.cash_in_lieu_pool(&asset), 1_000_000 - 700);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #8)")]
    fn reverse_split_cash_in_lieu_rejects_underfunded_pool() {
        let (env, client, admin, asset, usdc, _treasury, _cap_id) = setup_full();
        let alice = Address::generate(&env);
        client.record_shareholding(&admin, &asset, &alice, &103);

        let usdc_sac = StellarAssetClient::new(&env, &usdc);
        let funder = Address::generate(&env);
        usdc_sac.mint(&funder, &100);
        client.fund_cash_in_lieu_pool(&funder, &asset, &100);

        // Needs 300, only 100 funded.
        client.execute_reverse_split(&admin, &asset, &1, &5, &RoundingMode::CashInLieu, &500);
    }

    #[test]
    fn reverse_split_round_up_ceils_every_fractional_holder() {
        let (env, client, admin, asset, _usdc, _treasury, _cap_id) = setup_full();
        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let carol = Address::generate(&env);

        client.record_shareholding(&admin, &asset, &alice, &101); // ceil(101/5) = 21
        client.record_shareholding(&admin, &asset, &bob, &100);   // ceil(100/5) = 20
        client.record_shareholding(&admin, &asset, &carol, &1);   // ceil(1/5)   = 1

        let res = client.execute_reverse_split(&admin, &asset, &1, &5, &RoundingMode::RoundUp, &0);
        assert_eq!(res.post_split_supply, 42);
        assert_eq!(client.get_shares(&asset, &alice), 21);
        assert_eq!(client.get_shares(&asset, &bob), 20);
        assert_eq!(client.get_shares(&asset, &carol), 1);
        assert_eq!(client.total_shares(&asset), 42);
    }

    #[test]
    fn reverse_split_truncate_to_treasury_aggregates_dust() {
        let (env, client, admin, asset, _usdc, treasury, _cap_id) = setup_full();
        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let carol = Address::generate(&env);

        // 1-for-5: remainders are 3 + 4 + 2 = 9 -> 1 whole share to treasury, 4/5 extinguished.
        client.record_shareholding(&admin, &asset, &alice, &103);
        client.record_shareholding(&admin, &asset, &bob, &104);
        client.record_shareholding(&admin, &asset, &carol, &102);

        let res = client.execute_reverse_split(
            &admin,
            &asset,
            &1,
            &5,
            &RoundingMode::TruncateToTreasury,
            &0,
        );
        assert_eq!(res.treasury_dust_shares, 1);
        assert_eq!(res.extinguished_dust_num, 4);
        assert_eq!(client.get_shares(&asset, &alice), 20);
        assert_eq!(client.get_shares(&asset, &bob), 20);
        assert_eq!(client.get_shares(&asset, &carol), 20);
        assert_eq!(client.get_shares(&asset, &treasury), 1);
        assert_eq!(client.total_shares(&asset), 61);
        assert_eq!(res.post_split_supply, 61);
    }

    #[test]
    fn convertible_safe_uses_min_of_cap_and_discount_with_floor_and_ceil() {
        let (env, client, admin, asset, _usdc, _treasury, _cap_id) = setup_full();
        let founder = Address::generate(&env);
        let investor_a = Address::generate(&env);
        let investor_b = Address::generate(&env);

        // Pre-conversion supply = 1_000_000 shares.
        client.record_shareholding(&admin, &asset, &founder, &1_000_000);

        // Priced round PPS = 2.00 (20_000_000 scaled by PPS_SCALE=10^7).
        // Investor A: $100_000 principal, $1_500_000 valuation cap, 10% discount (1000 bps).
        //   discount_pps = 20_000_000 * 9000 / 10000 = 18_000_000 ($1.80)
        //   cap_pps = 1_500_000 * 10^7 / 1_000_000 = 15_000_000 ($1.50) -> cap wins!
        //   shares (Floor) = 100_000 * 10^7 / 15_000_000 = 66_666
        let id_a = client.issue_convertible(
            &admin,
            &asset,
            &investor_a,
            &100_000,
            &1_500_000,
            &1_000,
            &0,
        );
        let conv_a = client.convert_instrument(&admin, &id_a, &20_000_000, &ConversionRounding::Floor);
        assert_eq!(conv_a.effective_pps, 15_000_000);
        assert_eq!(conv_a.shares_issued, 66_666);
        assert_eq!(client.get_shares(&asset, &investor_a), 66_666);
        assert_eq!(client.total_shares(&asset), 1_066_666);

        // Investor B: $100_000 principal, uncapped (0), 20% discount (2000 bps), Ceil rounding.
        //   discount_pps = 20_000_000 * 8000 / 10000 = 16_000_000 ($1.60)
        //   Wait: 100_000 / 1.60 = 62_500 exact. Let's use principal = 100_001 -> 62_500.625 -> ceil = 62_501.
        let id_b = client.issue_convertible(
            &admin,
            &asset,
            &investor_b,
            &100_001,
            &0,
            &2_000,
            &50_000,
        );
        let conv_b = client.convert_instrument(&admin, &id_b, &20_000_000, &ConversionRounding::Ceil);
        assert_eq!(conv_b.effective_pps, 16_000_000);
        assert_eq!(conv_b.shares_issued, 62_501);
        assert_eq!(client.total_shares(&asset), 1_066_666 + 62_501);

        // Verify bit-exact supply sync against asset-token::total_supply().
        let mock_token = MockAssetTokenClient::new(&env, &asset);
        mock_token.set_supply(&(1_066_666 + 62_501));
        assert!(client.verify_supply_sync(&asset));
        mock_token.set_supply(&(1_066_666 + 62_500));
        assert!(!client.verify_supply_sync(&asset));
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #13)")]
    fn convertible_note_past_maturity_rejected() {
        let (env, client, admin, asset, _usdc, _treasury, _cap_id) = setup_full();
        let investor = Address::generate(&env);
        let id = client.issue_convertible(&admin, &asset, &investor, &50_000, &0, &1_000, &100);
        env.ledger().with_mut(|l| l.sequence_number = 101);
        client.convert_instrument(&admin, &id, &10_000_000, &ConversionRounding::Floor);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #12)")]
    fn convertible_cannot_convert_twice() {
        let (env, client, admin, asset, _usdc, _treasury, _cap_id) = setup_full();
        let investor = Address::generate(&env);
        let id = client.issue_convertible(&admin, &asset, &investor, &50_000, &0, &1_000, &0);
        client.convert_instrument(&admin, &id, &10_000_000, &ConversionRounding::Floor);
        client.convert_instrument(&admin, &id, &10_000_000, &ConversionRounding::Floor);
    }

    #[test]
    fn zero_supply_drift_across_1000_random_splits_and_conversions() {
        let (env, client, admin, asset, usdc, treasury, _cap_id) = setup_full();
        let usdc_sac = StellarAssetClient::new(&env, &usdc);
        let funder = Address::generate(&env);
        usdc_sac.mint(&funder, &1_000_000_000_000);
        client.fund_cash_in_lieu_pool(&funder, &asset, &1_000_000_000_000);

        let holders: [Address; 5] = [
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            treasury.clone(),
        ];
        for (idx, h) in holders.iter().enumerate() {
            client.record_shareholding(&admin, &asset, h, &(((idx as i128) + 1) * 100_003));
        }

        // Deterministic xorshift64 PRNG for 1,000 random operations.
        let mut state: u64 = 0x5EED_CAFE_BABE_1234;
        let mut next_u64 = || -> u64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for step in 0..1_000u32 {
            let op = next_u64() % 4;
            match op {
                0 => {
                    // Reverse split (ensure supply doesn't collapse to 0 too quickly by topping up if needed).
                    if client.total_shares(&asset) < 1_000 {
                        let h = &holders[(next_u64() as usize) % holders.len()];
                        let cur = client.get_shares(&asset, h);
                        client.record_shareholding(&admin, &asset, h, &(cur + 50_000));
                    }
                    let den = ((next_u64() % 7) + 2) as u32; // 2..=8
                    let num = ((next_u64() % (u64::from(den) - 1)) + 1) as u32; // 1..den
                    let mode = match next_u64() % 3 {
                        0 => RoundingMode::CashInLieu,
                        1 => RoundingMode::RoundUp,
                        _ => RoundingMode::TruncateToTreasury,
                    };
                    let price = ((next_u64() % 1_000) + 10) as i128;
                    client.execute_reverse_split(&admin, &asset, &num, &den, &mode, &price);
                }
                1 | 2 => {
                    // Issue and convert a SAFE/convertible note.
                    let h = &holders[(next_u64() as usize) % holders.len()];
                    let principal = ((next_u64() % 50_000) + 100) as i128;
                    let cap = if next_u64() % 2 == 0 {
                        0
                    } else {
                        ((next_u64() % 5_000_000) + 100_000) as i128
                    };
                    let discount_bps = (next_u64() % 4_000) as u32;
                    let id = client.issue_convertible(
                        &admin,
                        &asset,
                        h,
                        &principal,
                        &cap,
                        &discount_bps,
                        &0,
                    );
                    let pps = ((next_u64() % 50_000_000) + 1_000_000) as i128;
                    let rounding = if next_u64() % 2 == 0 {
                        ConversionRounding::Floor
                    } else {
                        ConversionRounding::Ceil
                    };
                    client.convert_instrument(&admin, &id, &pps, &rounding);
                }
                _ => {
                    // Direct shareholding update.
                    let h = &holders[(next_u64() as usize) % holders.len()];
                    let bal = ((next_u64() % 100_000) + 1) as i128;
                    client.record_shareholding(&admin, &asset, h, &bal);
                }
            }

            // Invariant: exact zero supply drift after every single step.
            let mut sum: i128 = 0;
            for h in holders.iter() {
                sum += client.get_shares(&asset, h);
            }
            assert_eq!(
                sum,
                client.total_shares(&asset),
                "supply drift detected at step {step}"
            );
        }
    }
}
