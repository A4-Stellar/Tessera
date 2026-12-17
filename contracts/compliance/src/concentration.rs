//! Cross-asset issuer concentration limits with dynamic portfolio aggregation (issue #536).
//!
//! Institutional RWA regulations (e.g., Reg CF, UCITS, issuer-level caps) bound
//! an investor's aggregate holdings across multiple tokenized assets from the
//! same issuer or asset class. This module tracks exposure keyed by
//! `(identity_group_id, issuer_group_id)` by querying `asset-token` balances
//! and `registry` asset metadata, optionally pricing positions in USD via a
//! SEP-40 price oracle, and aggregating balances across all wallets linked to
//! the same identity group (derived from `verifiable_credentials`) to prevent
//! split-account Sybil bypass.

use soroban_sdk::{
    contracttype, panic_with_error, xdr::ToXdr, Address, Bytes, BytesN, Env, IntoVal, String,
    Symbol, Val, Vec,
};

use crate::{oracle_verifier, Error};

pub const BASIS_POINTS: i128 = 10_000;
/// Normalized USD scale (7 decimals, matching Stellar's standard precision).
pub const USD_DECIMALS: u32 = 7;
/// Bounds to guarantee deterministic execution within Soroban CPU and
/// ledger-read-entry budgets.
pub const MAX_ISSUER_GROUPS: u32 = 8;
pub const MAX_ASSETS_PER_GROUP: u32 = 16;
pub const MAX_LINKED_ACCOUNTS: u32 = 8;

const MIN_PERSISTENT_TTL: u32 = 100_000;
const TARGET_PERSISTENT_TTL: u32 = 120_000;
const EXPOSURE_TEMP_TTL: u32 = 17_280; // ~24h at 5s ledgers

/// Configurable concentration cap for an issuer or asset-class group.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConcentrationLimit {
    /// Identifier of the issuer or asset-class group (e.g. SHA-256 of issuer).
    pub issuer_group_id: BytesN<32>,
    /// Maximum allowed share of aggregate issuer float in basis points
    /// (`1..=10_000`). `0` disables the BPS cap.
    pub max_bps: u32,
    /// Maximum allowed USD-equivalent exposure scaled to [`USD_DECIMALS`] (7
    /// decimals). `0` disables the USD cap.
    pub max_usd_equivalent: i128,
    /// Optional `tessera-registry` contract queried for active asset metadata.
    pub registry: Option<Address>,
    /// Registry asset IDs belonging to this issuer group (queried when
    /// `registry` is `Some`).
    pub asset_ids: Vec<u64>,
    /// Direct `asset-token` contract addresses belonging to this issuer group.
    pub token_contracts: Vec<Address>,
    /// Optional SEP-40 price oracle contract used to price each asset in USD.
    pub price_oracle: Option<Address>,
    /// Maximum acceptable age of a SEP-40 price observation in seconds.
    /// `0` disables staleness checks.
    pub max_price_age_secs: u64,
}

/// Cached cross-asset exposure snapshot stored in `TemporaryStorage` keyed by
/// `(identity_group_id, issuer_group_id)`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExposureSnapshot {
    pub identity_group_id: BytesN<32>,
    pub issuer_group_id: BytesN<32>,
    pub total_balance: i128,
    pub total_float: i128,
    pub usd_equivalent: i128,
    pub effective_bps: u32,
    pub last_checked_ledger: u32,
}

/// Wire-compatible mirror of `tessera_registry::AssetEntry` for cross-contract
/// `get_asset(asset_id)` decoding without introducing a crate dependency cycle.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct RegistryAssetEntry {
    pub id: u64,
    pub token_contract: Address,
    pub issuer: Address,
    pub name: String,
    pub asset_type: String,
    pub valuation: i128,
    pub created_at: u32,
    pub active: bool,
}

#[contracttype]
#[derive(Clone)]
pub(crate) enum ConcentrationDataKey {
    GroupList,
    ConfigVersion,
    Limit(BytesN<32>),
    AccountGroup(Address),
    GroupAccounts(BytesN<32>),
    Exposure(BytesN<32>, BytesN<32>),
    /// One-shot preflight clearance written by `check_group_exposure` (when
    /// `target_token` is supplied and allowed) and consumed by the subsequent
    /// `is_allowed` callback from `asset-token` within the same ledger so
    /// Soroban's no-re-entry rule is respected.
    PreflightPass(BytesN<32>, BytesN<32>),
}

fn config_version(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&ConcentrationDataKey::ConfigVersion)
        .unwrap_or(0)
}

fn bump_config_version(env: &Env) {
    let next = config_version(env).saturating_add(1);
    env.storage()
        .instance()
        .set(&ConcentrationDataKey::ConfigVersion, &next);
}

pub(crate) fn set_limit(env: &Env, limit: ConcentrationLimit) {
    if limit.max_bps > BASIS_POINTS as u32
        || limit.max_usd_equivalent < 0
        || (limit.max_bps == 0 && limit.max_usd_equivalent == 0)
    {
        panic_with_error!(env, Error::ConcentrationLimitInvalid);
    }
    let total_assets = limit
        .asset_ids
        .len()
        .saturating_add(limit.token_contracts.len());
    if total_assets == 0 || total_assets > MAX_ASSETS_PER_GROUP {
        panic_with_error!(env, Error::ConcentrationLimitInvalid);
    }
    if !limit.asset_ids.is_empty() && limit.registry.is_none() {
        panic_with_error!(env, Error::ConcentrationLimitInvalid);
    }

    let mut groups = group_list(env);
    let already_present = groups.iter().any(|g| g == limit.issuer_group_id);
    if !already_present {
        if groups.len() >= MAX_ISSUER_GROUPS {
            panic_with_error!(env, Error::ConcentrationGroupLimitReached);
        }
        groups.push_back(limit.issuer_group_id.clone());
        env.storage()
            .instance()
            .set(&ConcentrationDataKey::GroupList, &groups);
    }

    env.storage()
        .instance()
        .set(&ConcentrationDataKey::Limit(limit.issuer_group_id.clone()), &limit);
    bump_config_version(env);
}

pub(crate) fn remove_limit(env: &Env, issuer_group_id: &BytesN<32>) {
    env.storage()
        .instance()
        .remove(&ConcentrationDataKey::Limit(issuer_group_id.clone()));
    let mut groups = group_list(env);
    if let Some(idx) = groups.iter().position(|g| g == *issuer_group_id) {
        groups.remove(idx as u32);
        env.storage()
            .instance()
            .set(&ConcentrationDataKey::GroupList, &groups);
    }
    bump_config_version(env);
}

pub(crate) fn get_limit(env: &Env, issuer_group_id: &BytesN<32>) -> Option<ConcentrationLimit> {
    env.storage()
        .instance()
        .get(&ConcentrationDataKey::Limit(issuer_group_id.clone()))
}

pub(crate) fn group_list(env: &Env) -> Vec<BytesN<32>> {
    env.storage()
        .instance()
        .get(&ConcentrationDataKey::GroupList)
        .unwrap_or_else(|| Vec::new(env))
}

/// Bind `account` to a linked-identity group ID so all wallets sharing the
/// same legal identity are aggregated together.
pub(crate) fn link_account(env: &Env, account: &Address, identity_group_id: &BytesN<32>) {
    // If previously linked to a different group, unlink first so no stale
    // membership remains.
    if let Some(existing) = env
        .storage()
        .persistent()
        .get::<_, BytesN<32>>(&ConcentrationDataKey::AccountGroup(account.clone()))
    {
        if existing == *identity_group_id {
            return;
        }
        unlink_account(env, account);
    }

    let members_key = ConcentrationDataKey::GroupAccounts(identity_group_id.clone());
    let mut members: Vec<Address> = env
        .storage()
        .persistent()
        .get(&members_key)
        .unwrap_or_else(|| Vec::new(env));

    if !members.iter().any(|a| a == *account) {
        if members.len() >= MAX_LINKED_ACCOUNTS {
            panic_with_error!(env, Error::LinkedAccountLimitReached);
        }
        members.push_back(account.clone());
    }

    let acct_key = ConcentrationDataKey::AccountGroup(account.clone());
    env.storage().persistent().set(&acct_key, identity_group_id);
    env.storage()
        .persistent()
        .extend_ttl(&acct_key, MIN_PERSISTENT_TTL, TARGET_PERSISTENT_TTL);
    env.storage().persistent().set(&members_key, &members);
    env.storage()
        .persistent()
        .extend_ttl(&members_key, MIN_PERSISTENT_TTL, TARGET_PERSISTENT_TTL);
    bump_config_version(env);
}

pub(crate) fn unlink_account(env: &Env, account: &Address) {
    let acct_key = ConcentrationDataKey::AccountGroup(account.clone());
    let Some(group_id) = env
        .storage()
        .persistent()
        .get::<_, BytesN<32>>(&acct_key)
    else {
        return;
    };
    env.storage().persistent().remove(&acct_key);

    let members_key = ConcentrationDataKey::GroupAccounts(group_id);
    let mut members: Vec<Address> = env
        .storage()
        .persistent()
        .get(&members_key)
        .unwrap_or_else(|| Vec::new(env));
    if let Some(idx) = members.iter().position(|a| a == *account) {
        members.remove(idx as u32);
        if members.is_empty() {
            env.storage().persistent().remove(&members_key);
        } else {
            env.storage().persistent().set(&members_key, &members);
        }
    }
    bump_config_version(env);
}

/// Return the identity group ID for `account`, falling back to a deterministic
/// single-holder hash if the account has not been linked to a multi-wallet
/// identity group.
pub(crate) fn identity_group_of(env: &Env, account: &Address) -> BytesN<32> {
    if let Some(group_id) = env
        .storage()
        .persistent()
        .get::<_, BytesN<32>>(&ConcentrationDataKey::AccountGroup(account.clone()))
    {
        return group_id;
    }
    let mut preimage = Bytes::from_slice(env, b"TESSERA_SINGLE_HOLDER_V1");
    preimage.append(&account.clone().to_xdr(env));
    env.crypto().sha256(&preimage).into()
}

pub(crate) fn linked_accounts(env: &Env, account: &Address) -> Vec<Address> {
    if let Some(group_id) = env
        .storage()
        .persistent()
        .get::<_, BytesN<32>>(&ConcentrationDataKey::AccountGroup(account.clone()))
    {
        let members: Vec<Address> = env
            .storage()
            .persistent()
            .get(&ConcentrationDataKey::GroupAccounts(group_id))
            .unwrap_or_else(|| Vec::new(env));
        if !members.is_empty() {
            return members;
        }
    }
    let mut single = Vec::new(env);
    single.push_back(account.clone());
    single
}

pub(crate) fn get_exposure_snapshot(
    env: &Env,
    holder: &Address,
    issuer_group_id: &BytesN<32>,
) -> Option<ExposureSnapshot> {
    let identity_key = identity_group_of(env, holder);
    env.storage()
        .temporary()
        .get(&ConcentrationDataKey::Exposure(
            identity_key,
            issuer_group_id.clone(),
        ))
}

/// Fast-path check invoked during `is_allowed`: returns `true` immediately when
/// no concentration limits are configured, otherwise verifies that `holder`
/// (aggregated across any linked identity accounts) is within every configured
/// issuer group's cap.
pub(crate) fn check_all_limits_for_holder(env: &Env, holder: &Address) -> bool {
    // The compliance admin (issuer treasury) holds undistributed supply and is
    // exempt from investor concentration limits.
    if let Some(admin) = env
        .storage()
        .instance()
        .get::<_, Address>(&crate::DataKey::Admin)
    {
        if admin == *holder {
            return true;
        }
    }
    let groups = group_list(env);
    if groups.is_empty() {
        return true;
    }
    let identity_key = identity_group_of(env, holder);
    let now = env.ledger().sequence();
    let version = config_version(env);
    for group_id in groups.iter() {
        let pass_key = ConcentrationDataKey::PreflightPass(identity_key.clone(), group_id.clone());
        if let Some((pass_ledger, pass_version)) =
            env.storage().temporary().get::<_, (u32, u64)>(&pass_key)
        {
            env.storage().temporary().remove(&pass_key);
            if pass_ledger == now && pass_version == version {
                continue;
            }
        }
        if !check_group_exposure(env, holder, &group_id, None, 0) {
            return false;
        }
    }
    true
}

/// Evaluate `holder`'s aggregate exposure across all assets in `issuer_group_id`,
/// optionally adding a prospective `additional_amount` on `target_token` (e.g.
/// before a mint or incoming transfer).
pub(crate) fn check_group_exposure(
    env: &Env,
    holder: &Address,
    issuer_group_id: &BytesN<32>,
    target_token: Option<&Address>,
    additional_amount: i128,
) -> bool {
    if additional_amount < 0 {
        return false;
    }
    let Some(limit) = get_limit(env, issuer_group_id) else {
        return true;
    };

    let identity_key = identity_group_of(env, holder);
    let accounts = linked_accounts(env, holder);

    let mut total_balance: i128 = 0;
    let mut total_float: i128 = 0;
    let mut total_usd: i128 = 0;
    let mut seen_tokens: Vec<Address> = Vec::new(env);
    let mut pricing_failed = false;

    // 1. Registry-backed assets (verifies `active` flag and pulls valuation).
    if let Some(ref registry) = limit.registry {
        for asset_id in limit.asset_ids.iter() {
            let entry = query_registry_asset(env, registry, asset_id);
            if !entry.active {
                continue;
            }
            if seen_tokens.iter().any(|t| t == entry.token_contract) {
                continue;
            }
            seen_tokens.push_back(entry.token_contract.clone());

            let extra = match target_token {
                Some(t) if *t == entry.token_contract => additional_amount,
                _ => 0,
            };
            if !accumulate_token_exposure(
                env,
                &entry.token_contract,
                &accounts,
                extra,
                &limit,
                Some(entry.valuation),
                &mut total_balance,
                &mut total_float,
                &mut total_usd,
                &mut pricing_failed,
            ) {
                return false;
            }
        }
    }

    // 2. Direct asset-token addresses (deduplicated against registry entries).
    for token in limit.token_contracts.iter() {
        if seen_tokens.iter().any(|t| t == token) {
            continue;
        }
        seen_tokens.push_back(token.clone());

        let extra = match target_token {
            Some(t) if *t == token => additional_amount,
            _ => 0,
        };
        if !accumulate_token_exposure(
            env,
            &token,
            &accounts,
            extra,
            &limit,
            None,
            &mut total_balance,
            &mut total_float,
            &mut total_usd,
            &mut pricing_failed,
        ) {
            return false;
        }
    }

    // Compute effective BPS (rounded up on non-zero remainder so reporting is
    // conservative; cap comparison uses exact cross-multiplication).
    let effective_bps: u32 = if total_float > 0 && total_balance > 0 {
        match total_balance.checked_mul(BASIS_POINTS) {
            Some(num) => {
                let q = num / total_float;
                let r = num % total_float;
                let rounded = if r > 0 { q.saturating_add(1) } else { q };
                if rounded > u32::MAX as i128 {
                    u32::MAX
                } else {
                    rounded as u32
                }
            }
            None => u32::MAX,
        }
    } else {
        0
    };

    let bps_ok = if limit.max_bps > 0 && total_float > 0 {
        match (
            total_balance.checked_mul(BASIS_POINTS),
            total_float.checked_mul(limit.max_bps as i128),
        ) {
            (Some(lhs), Some(rhs)) => lhs <= rhs,
            _ => false,
        }
    } else {
        true
    };

    let usd_ok = if limit.max_usd_equivalent > 0 {
        !pricing_failed && total_usd <= limit.max_usd_equivalent
    } else {
        true
    };

    let snapshot = ExposureSnapshot {
        identity_group_id: identity_key.clone(),
        issuer_group_id: issuer_group_id.clone(),
        total_balance,
        total_float,
        usd_equivalent: total_usd,
        effective_bps,
        last_checked_ledger: env.ledger().sequence(),
    };
    let snap_key = ConcentrationDataKey::Exposure(identity_key.clone(), issuer_group_id.clone());
    env.storage().temporary().set(&snap_key, &snapshot);
    env.storage()
        .temporary()
        .extend_ttl(&snap_key, EXPOSURE_TEMP_TTL, EXPOSURE_TEMP_TTL);

    let allowed = bps_ok && usd_ok;
    if allowed && target_token.is_some() {
        let pass_key =
            ConcentrationDataKey::PreflightPass(identity_key, issuer_group_id.clone());
        env.storage()
            .temporary()
            .set(&pass_key, &(env.ledger().sequence(), config_version(env)));
    }
    allowed
}

#[allow(clippy::too_many_arguments)]
fn accumulate_token_exposure(
    env: &Env,
    token: &Address,
    accounts: &Vec<Address>,
    additional_amount: i128,
    limit: &ConcentrationLimit,
    registry_valuation: Option<i128>,
    total_balance: &mut i128,
    total_float: &mut i128,
    total_usd: &mut i128,
    pricing_failed: &mut bool,
) -> bool {
    let supply = query_token_total_supply(env, token);
    if supply < 0 {
        return false;
    }

    let mut token_bal: i128 = 0;
    for acct in accounts.iter() {
        let bal = query_token_balance(env, token, &acct);
        if bal < 0 {
            return false;
        }
        token_bal = match token_bal.checked_add(bal) {
            Some(v) => v,
            None => return false,
        };
    }
    token_bal = match token_bal.checked_add(additional_amount) {
        Some(v) => v,
        None => return false,
    };

    *total_balance = match total_balance.checked_add(token_bal) {
        Some(v) => v,
        None => return false,
    };
    *total_float = match total_float.checked_add(supply) {
        Some(v) => v,
        None => return false,
    };

    if limit.max_usd_equivalent > 0 && token_bal > 0 {
        if let Some(ref oracle) = limit.price_oracle {
            match oracle_verifier::query_sep40_price(env, oracle, token, limit.max_price_age_secs) {
                Some((price, decimals)) => {
                    match value_in_usd_7dec(token_bal, price, decimals) {
                        Some(usd) => {
                            *total_usd = match total_usd.checked_add(usd) {
                                Some(v) => v,
                                None => return false,
                            };
                        }
                        None => return false,
                    }
                }
                None => {
                    *pricing_failed = true;
                }
            }
        } else if let Some(val) = registry_valuation {
            if val > 0 && supply > 0 {
                let usd = match token_bal.checked_mul(val) {
                    Some(num) => num / supply,
                    None => return false,
                };
                *total_usd = match total_usd.checked_add(usd) {
                    Some(v) => v,
                    None => return false,
                };
            } else {
                *pricing_failed = true;
            }
        } else {
            *pricing_failed = true;
        }
    }

    true
}

/// Convert `amount * price` (where `price` has `price_decimals` decimal places)
/// into USD scaled to [`USD_DECIMALS`] (7 decimals).
fn value_in_usd_7dec(amount: i128, price: i128, price_decimals: u32) -> Option<i128> {
    let raw = amount.checked_mul(price)?;
    if price_decimals == USD_DECIMALS {
        Some(raw)
    } else if price_decimals > USD_DECIMALS {
        let diff = price_decimals - USD_DECIMALS;
        if diff > 38 {
            return Some(0);
        }
        let scale = 10i128.checked_pow(diff)?;
        Some(raw / scale)
    } else {
        let diff = USD_DECIMALS - price_decimals;
        if diff > 38 {
            return None;
        }
        let scale = 10i128.checked_pow(diff)?;
        raw.checked_mul(scale)
    }
}

fn query_token_balance(env: &Env, token: &Address, account: &Address) -> i128 {
    let args: Vec<Val> = (account.clone(),).into_val(env);
    env.invoke_contract(token, &Symbol::new(env, "balance"), args)
}

fn query_token_total_supply(env: &Env, token: &Address) -> i128 {
    env.invoke_contract(token, &Symbol::new(env, "total_supply"), Vec::new(env))
}

fn query_registry_asset(env: &Env, registry: &Address, asset_id: u64) -> RegistryAssetEntry {
    let args: Vec<Val> = (asset_id,).into_val(env);
    env.invoke_contract(registry, &Symbol::new(env, "get_asset"), args)
}
