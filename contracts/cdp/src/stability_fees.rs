//! Continuous Per-Ledger Stability Fee Accrual (Issue #554).
//!
//! Implements per-ledger debt index accrual for stability fees, indexed globally
//! per collateral type to avoid per-position tracking overhead.

use soroban_sdk::{contracttype, Env};

/// Global debt index per collateral type (multiplicative factor)
/// new_debt = debt_at_opening * (debt_index_now / debt_index_at_opening)
#[contracttype]
#[derive(Clone, Copy, Debug)]
pub struct DebtIndex {
    /// Current debt multiplier (1e18 scale = no fees yet)
    pub index: i128,
    /// Ledger at which this index was last updated
    pub last_updated_ledger: u32,
}

impl DebtIndex {
    pub fn new() -> Self {
        Self {
            index: 1_000_000_000_000_000_000i128, // 1e18 = unity
            last_updated_ledger: 0,
        }
    }

    /// Compute accrued debt index for a given position
    pub fn compute_current_debt(
        &self,
        original_debt: i128,
        original_debt_index: i128,
    ) -> i128 {
        if original_debt_index == 0 {
            return original_debt;
        }
        // current_debt = original_debt * (current_index / original_index)
        // = original_debt * current_index / original_index
        let scaled = original_debt
            .saturating_mul(self.index)
            / original_debt_index;
        scaled
    }

    /// Apply interest accrual to the debt index
    /// Increments index by rate_bps per ledger since last update
    pub fn accrue_interest(
        &mut self,
        env: &Env,
        stability_fee_bps: i128,
    ) {
        let current_ledger = env.ledger().sequence();
        let ledgers_elapsed = current_ledger.saturating_sub(self.last_updated_ledger);

        if ledgers_elapsed == 0 {
            return; // No time has passed
        }

        // Per-ledger accrual: 1 + (rate_bps / 10000)^(ledgers_elapsed)
        // For small rates and short times, approximate as: 1 + (ledgers_elapsed * rate_bps / 10000)
        // More precisely (using exponentiation): index *= (1 + rate_bps / 10000)^ledgers_elapsed

        let rate_per_ledger = stability_fee_bps.saturating_mul(ledgers_elapsed as i128) / 10_000i128;
        let multiplier = 1_000_000_000_000_000_000i128.saturating_add(rate_per_ledger);

        self.index = self.index
            .saturating_mul(multiplier)
            / 1_000_000_000_000_000_000i128;

        self.last_updated_ledger = current_ledger;
    }
}

/// Position-specific debt tracking with index snapshot
#[contracttype]
#[derive(Clone, Copy, Debug)]
pub struct PositionDebtState {
    /// Original borrowed amount (at the time of borrow)
    pub original_debt_amount: i128,
    /// Debt index snapshot at time of borrow
    pub debt_index_at_borrow: i128,
    /// Cumulative stability fees paid (for bookkeeping)
    pub fees_paid: i128,
}

impl PositionDebtState {
    pub fn new(amount: i128, index: i128) -> Self {
        Self {
            original_debt_amount: amount,
            debt_index_at_borrow: index,
            fees_paid: 0,
        }
    }

    /// Calculate current debt including accrued fees
    pub fn current_debt(&self, global_index: i128) -> i128 {
        if self.debt_index_at_borrow == 0 {
            return self.original_debt_amount;
        }
        self.original_debt_amount
            .saturating_mul(global_index)
            / self.debt_index_at_borrow
    }

    /// Calculate accumulated fees only
    pub fn accumulated_fees(&self, global_index: i128) -> i128 {
        let current = self.current_debt(global_index);
        current.saturating_sub(self.original_debt_amount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_debt_index_initialization() {
        let idx = DebtIndex::new();
        assert_eq!(idx.index, 1_000_000_000_000_000_000i128);
        assert_eq!(idx.last_updated_ledger, 0);
    }

    #[test]
    fn test_debt_computation_no_fees() {
        let index = DebtIndex::new();
        let original_debt = 100_000_000i128;
        let original_index = index.index;

        let current = index.compute_current_debt(original_debt, original_index);
        assert_eq!(current, original_debt, "No fees: debt unchanged");
    }

    #[test]
    fn test_position_debt_state() {
        let borrow_amount = 100_000_000i128;
        let borrow_index = 1_000_000_000_000_000_000i128;

        let pos = PositionDebtState::new(borrow_amount, borrow_index);
        assert_eq!(pos.original_debt_amount, borrow_amount);
        assert_eq!(pos.debt_index_at_borrow, borrow_index);

        // No fee accrual yet
        let current = pos.current_debt(borrow_index);
        assert_eq!(current, borrow_amount);

        let fees = pos.accumulated_fees(borrow_index);
        assert_eq!(fees, 0);
    }

    #[test]
    fn test_position_debt_with_accrual() {
        let borrow_amount = 100_000_000i128;
        let borrow_index = 1_000_000_000_000_000_000i128;
        let pos = PositionDebtState::new(borrow_amount, borrow_index);

        // After 1% accrual on the global index
        let new_index = 1_010_000_000_000_000_000i128; // 1% higher
        let current = pos.current_debt(new_index);
        assert_eq!(current, 101_000_000i128); // 1% more

        let fees = pos.accumulated_fees(new_index);
        assert_eq!(fees, 1_000_000i128); // Exactly 1% fee
    }
}
