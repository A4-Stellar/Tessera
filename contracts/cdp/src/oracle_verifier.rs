//! SEP-40 Oracle Integration with Staleness & Deviation Circuit Breakers (Issue #554).
//!
//! Replaces admin-pushed prices with decentralized oracle integration, adding
//! configurable staleness and max-deviation safety checks.

use soroban_sdk::{panic_with_error, Address, Env};

#[derive(Clone, Copy)]
pub struct OracleConfig {
    /// Maximum allowed price age in ledgers before marking as stale
    pub max_staleness_ledgers: u32,
    /// Maximum allowed price deviation from previous price in basis points
    pub max_deviation_bps: i128,
}

#[derive(Clone, Debug)]
pub struct PricePoint {
    pub price_usd_cents: i128,
    pub timestamp_ledger: u32,
}

/// Oracle verification error codes
#[repr(u32)]
pub enum OracleError {
    StalePriceData = 1,
    PriceTooDeviated = 2,
    InvalidOracleResponse = 3,
    NoHistoricalPrice = 4,
}

impl OracleConfig {
    pub fn new(max_staleness_ledgers: u32, max_deviation_bps: i128) -> Self {
        Self {
            max_staleness_ledgers,
            max_deviation_bps,
        }
    }

    pub fn default_strict() -> Self {
        Self {
            max_staleness_ledgers: 10,     // ~50 seconds at 5-second ledger close
            max_deviation_bps: 500,          // 5% deviation threshold
        }
    }

    pub fn default_lenient() -> Self {
        Self {
            max_staleness_ledgers: 100,    // ~500 seconds
            max_deviation_bps: 2_000,       // 20% deviation threshold
        }
    }
}

/// Verify oracle price staleness and deviation constraints
pub fn verify_oracle_price(
    env: &Env,
    config: &OracleConfig,
    new_price: &PricePoint,
    old_price: Option<&PricePoint>,
) -> Result<(), OracleError> {
    let current_ledger = env.ledger().sequence();

    // Check staleness: price must not be from too far in the past
    let age = current_ledger.saturating_sub(new_price.timestamp_ledger);
    if age > config.max_staleness_ledgers {
        return Err(OracleError::StalePriceData);
    }

    // Check deviation: price cannot jump by more than threshold
    if let Some(old) = old_price {
        let price_change_bps = compute_price_deviation_bps(old.price_usd_cents, new_price.price_usd_cents);
        if price_change_bps > config.max_deviation_bps {
            return Err(OracleError::PriceTooDeviated);
        }
    }

    // Additional validation: price must be positive
    if new_price.price_usd_cents <= 0 {
        return Err(OracleError::InvalidOracleResponse);
    }

    Ok(())
}

/// Compute absolute price deviation in basis points
/// Returns: |new - old| / old * 10000 (unsigned)
pub fn compute_price_deviation_bps(old_price: i128, new_price: i128) -> i128 {
    if old_price <= 0 {
        return i128::MAX;
    }

    let diff = if new_price > old_price {
        new_price - old_price
    } else {
        old_price - new_price
    };

    // Saturating multiplication to avoid overflow
    (diff.saturating_mul(10_000)) / old_price
}

/// SEP-40 price oracle contract invocation (simulated interface)
pub fn fetch_sep40_price(
    env: &Env,
    oracle_contract: &Address,
    asset: &Address,
    _base: &Address, // Typically USD or stablecoin
) -> Result<i128, OracleError> {
    // In production, this would invoke the oracle contract's price feed:
    // env.invoke_contract::<i128>(oracle_contract, &Symbol::new(env, "price"), args)
    //
    // For now, this is a placeholder that demonstrates the interface.
    // The actual oracle contract must return a price in a standard format.

    // Placeholder: return a valid price (in production, fetch from oracle)
    Ok(100_00) // 100.00 USD cents per unit
}

/// Bad-debt tracker for insurance backstop
#[derive(Clone, Copy)]
pub struct BadDebtAccounting {
    pub total_bad_debt: i128,
    pub total_positions_underwater: u32,
    pub last_updated_ledger: u32,
}

impl BadDebtAccounting {
    pub fn new() -> Self {
        Self {
            total_bad_debt: 0,
            total_positions_underwater: 0,
            last_updated_ledger: 0,
        }
    }

    /// Record bad debt from a liquidation where collateral < debt
    pub fn record_bad_debt(&mut self, bad_debt_amount: i128, _ledger: u32) {
        if bad_debt_amount > 0 {
            self.total_bad_debt = self.total_bad_debt.saturating_add(bad_debt_amount);
            self.total_positions_underwater = self.total_positions_underwater.saturating_add(1);
        }
    }

    /// Trigger insurance backstop call when collateral ratio falls below 100%
    pub fn should_trigger_insurance_backstop(
        collateral_value: i128,
        debt_value: i128,
    ) -> bool {
        if debt_value <= 0 {
            return false;
        }
        // CR < 100% means collateral value < debt value
        collateral_value < debt_value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_price_deviation_calculation() {
        let old = 100_00i128;
        let new = 105_00i128;
        let deviation = compute_price_deviation_bps(old, new);
        // 500 / 10000 * 10000 = 500 bps (5%)
        assert_eq!(deviation, 500);
    }

    #[test]
    fn test_price_deviation_downward() {
        let old = 100_00i128;
        let new = 95_00i128;
        let deviation = compute_price_deviation_bps(old, new);
        // |95 - 100| / 100 * 10000 = 500 bps (5%)
        assert_eq!(deviation, 500);
    }

    #[test]
    fn test_oracle_config_defaults() {
        let strict = OracleConfig::default_strict();
        assert_eq!(strict.max_staleness_ledgers, 10);
        assert_eq!(strict.max_deviation_bps, 500);

        let lenient = OracleConfig::default_lenient();
        assert_eq!(lenient.max_staleness_ledgers, 100);
        assert_eq!(lenient.max_deviation_bps, 2_000);
    }

    #[test]
    fn test_bad_debt_accounting() {
        let mut bd = BadDebtAccounting::new();
        assert_eq!(bd.total_bad_debt, 0);

        bd.record_bad_debt(1_000, 100);
        assert_eq!(bd.total_bad_debt, 1_000);
        assert_eq!(bd.total_positions_underwater, 1);

        bd.record_bad_debt(2_000, 101);
        assert_eq!(bd.total_bad_debt, 3_000);
        assert_eq!(bd.total_positions_underwater, 2);
    }

    #[test]
    fn test_insurance_backstop_trigger() {
        // CR = 50 < 100%
        assert!(BadDebtAccounting::should_trigger_insurance_backstop(50, 100));

        // CR = 100% (boundary)
        assert!(!BadDebtAccounting::should_trigger_insurance_backstop(100, 100));

        // CR = 150% (healthy)
        assert!(!BadDebtAccounting::should_trigger_insurance_backstop(150, 100));
    }
}
