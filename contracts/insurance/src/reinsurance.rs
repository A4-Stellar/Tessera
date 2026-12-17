//! Senior/junior reinsurance capital and parametric claim execution.

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, Address,
    Env,
};

const BPS: i128 = 10_000;

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapitalTranche {
    JuniorFirstLoss,
    SeniorReinsurance,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParametricPolicy {
    pub id: u64,
    pub beneficiary: Address,
    pub coverage: i128,
    pub threshold_bps: u32,
    pub consecutive_ledgers: u32,
    pub pending: bool,
    pub paid: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OracleProof {
    pub oracle: Address,
    pub observed_depeg_bps: u32,
    pub consecutive_ledgers: u32,
    pub observation_ledger: u32,
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ReinsuranceError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    InvalidAmount = 4,
    InvalidBps = 5,
    PolicyNotFound = 6,
    InvalidOracleProof = 7,
    ClaimAlreadyProcessed = 8,
    InsufficientCapital = 9,
    SolvencyFloor = 10,
}

#[contracttype]
#[derive(Clone)]
enum Key {
    Admin,
    Oracle,
    MinSolvencyBps,
    JuniorPremiumBps,
    JuniorCapital,
    SeniorCapital,
    ActiveExposure,
    PendingClaims,
    NextPolicyId,
    Policy(u64),
}

#[contract]
pub struct ReinsurancePool;

#[contractimpl]
impl ReinsurancePool {
    pub fn initialize(
        env: Env,
        admin: Address,
        oracle: Address,
        min_solvency_bps: u32,
        junior_premium_bps: u32,
    ) {
        if env.storage().instance().has(&Key::Admin) {
            panic_with_error!(env, ReinsuranceError::AlreadyInitialized);
        }
        admin.require_auth();
        if min_solvency_bps == 0 || junior_premium_bps > 10_000 {
            panic_with_error!(env, ReinsuranceError::InvalidBps);
        }
        env.storage().instance().set(&Key::Admin, &admin);
        env.storage().instance().set(&Key::Oracle, &oracle);
        env.storage()
            .instance()
            .set(&Key::MinSolvencyBps, &min_solvency_bps);
        env.storage()
            .instance()
            .set(&Key::JuniorPremiumBps, &junior_premium_bps);
        env.storage().instance().set(&Key::JuniorCapital, &0i128);
        env.storage().instance().set(&Key::SeniorCapital, &0i128);
        env.storage().instance().set(&Key::ActiveExposure, &0i128);
        env.storage().instance().set(&Key::PendingClaims, &0u32);
        env.storage().instance().set(&Key::NextPolicyId, &1u64);
    }

    pub fn deposit_capital(env: Env, provider: Address, tranche: CapitalTranche, amount: i128) {
        provider.require_auth();
        if amount <= 0 {
            panic_with_error!(env, ReinsuranceError::InvalidAmount);
        }
        let key = Self::tranche_key(tranche);
        let current: i128 = env.storage().instance().get(&key).unwrap_or(0);
        env.storage().instance().set(&key, &(current + amount));
        env.events()
            .publish((symbol_short!("capital"), provider), (tranche, amount));
    }

    /// Split collected premiums between the first-loss and senior pools.
    pub fn accrue_premium(env: Env, amount: i128) -> (i128, i128) {
        if amount <= 0 {
            panic_with_error!(env, ReinsuranceError::InvalidAmount);
        }
        let junior_bps: u32 = env
            .storage()
            .instance()
            .get(&Key::JuniorPremiumBps)
            .unwrap_or_else(|| panic_with_error!(env, ReinsuranceError::NotInitialized));
        let junior = amount * i128::from(junior_bps) / BPS;
        let senior = amount - junior;
        Self::credit(&env, Key::JuniorCapital, junior);
        Self::credit(&env, Key::SeniorCapital, senior);
        (junior, senior)
    }

    pub fn open_parametric_policy(
        env: Env,
        admin: Address,
        beneficiary: Address,
        coverage: i128,
        threshold_bps: u32,
        consecutive_ledgers: u32,
    ) -> u64 {
        Self::require_admin(&env, &admin);
        if coverage <= 0 || threshold_bps == 0 || consecutive_ledgers == 0 {
            panic_with_error!(env, ReinsuranceError::InvalidAmount);
        }
        let id: u64 = env.storage().instance().get(&Key::NextPolicyId).unwrap_or(1);
        let policy = ParametricPolicy {
            id,
            beneficiary,
            coverage,
            threshold_bps,
            consecutive_ledgers,
            pending: false,
            paid: false,
        };
        env.storage().persistent().set(&Key::Policy(id), &policy);
        env.storage().instance().set(&Key::NextPolicyId, &(id + 1));
        Self::credit(&env, Key::ActiveExposure, coverage);
        id
    }

    /// Validate a SEP-40 observation supplied by the authorized oracle and
    /// absorb the claim through junior capital before touching senior capital.
    pub fn trigger_parametric_claim(env: Env, policy_id: u64, proof: OracleProof) -> (i128, i128) {
        proof.oracle.require_auth();
        let oracle: Address = env
            .storage()
            .instance()
            .get(&Key::Oracle)
            .unwrap_or_else(|| panic_with_error!(env, ReinsuranceError::NotInitialized));
        let mut policy: ParametricPolicy = env
            .storage()
            .persistent()
            .get(&Key::Policy(policy_id))
            .unwrap_or_else(|| panic_with_error!(env, ReinsuranceError::PolicyNotFound));
        if policy.paid {
            panic_with_error!(env, ReinsuranceError::ClaimAlreadyProcessed);
        }
        if proof.oracle != oracle
            || proof.observed_depeg_bps <= policy.threshold_bps
            || proof.consecutive_ledgers < policy.consecutive_ledgers
            || proof.observation_ledger > env.ledger().sequence()
        {
            panic_with_error!(env, ReinsuranceError::InvalidOracleProof);
        }

        let junior: i128 = env.storage().instance().get(&Key::JuniorCapital).unwrap_or(0);
        let senior: i128 = env.storage().instance().get(&Key::SeniorCapital).unwrap_or(0);
        if junior + senior < policy.coverage {
            panic_with_error!(env, ReinsuranceError::InsufficientCapital);
        }
        let junior_loss = core::cmp::min(junior, policy.coverage);
        let senior_loss = policy.coverage - junior_loss;
        env.storage()
            .instance()
            .set(&Key::JuniorCapital, &(junior - junior_loss));
        env.storage()
            .instance()
            .set(&Key::SeniorCapital, &(senior - senior_loss));
        let exposure: i128 = env.storage().instance().get(&Key::ActiveExposure).unwrap_or(0);
        env.storage()
            .instance()
            .set(&Key::ActiveExposure, &exposure.saturating_sub(policy.coverage));
        if policy.pending {
            let pending: u32 = env.storage().instance().get(&Key::PendingClaims).unwrap_or(0);
            env.storage()
                .instance()
                .set(&Key::PendingClaims, &pending.saturating_sub(1));
        }
        policy.paid = true;
        policy.pending = false;
        env.storage().persistent().set(&Key::Policy(policy_id), &policy);
        env.events().publish(
            (symbol_short!("parampay"), policy.beneficiary),
            (policy_id, junior_loss, senior_loss),
        );
        (junior_loss, senior_loss)
    }

    /// Mark a validated claim as pending while off-chain settlement evidence is
    /// assembled. Any pending claim blocks capital withdrawals.
    pub fn set_claim_pending(env: Env, admin: Address, policy_id: u64, pending: bool) {
        Self::require_admin(&env, &admin);
        let mut policy: ParametricPolicy = env
            .storage()
            .persistent()
            .get(&Key::Policy(policy_id))
            .unwrap_or_else(|| panic_with_error!(env, ReinsuranceError::PolicyNotFound));
        if policy.paid {
            panic_with_error!(env, ReinsuranceError::ClaimAlreadyProcessed);
        }
        if policy.pending == pending {
            return;
        }
        let count: u32 = env.storage().instance().get(&Key::PendingClaims).unwrap_or(0);
        let next = if pending {
            count.saturating_add(1)
        } else {
            count.saturating_sub(1)
        };
        policy.pending = pending;
        env.storage().persistent().set(&Key::Policy(policy_id), &policy);
        env.storage().instance().set(&Key::PendingClaims, &next);
    }

    pub fn withdraw_capital(
        env: Env,
        provider: Address,
        tranche: CapitalTranche,
        amount: i128,
    ) {
        provider.require_auth();
        if amount <= 0 {
            panic_with_error!(env, ReinsuranceError::InvalidAmount);
        }
        let pending: u32 = env.storage().instance().get(&Key::PendingClaims).unwrap_or(0);
        let junior: i128 = env.storage().instance().get(&Key::JuniorCapital).unwrap_or(0);
        let senior: i128 = env.storage().instance().get(&Key::SeniorCapital).unwrap_or(0);
        let exposure: i128 = env.storage().instance().get(&Key::ActiveExposure).unwrap_or(0);
        let min_ratio: u32 = env.storage().instance().get(&Key::MinSolvencyBps).unwrap_or(0);
        let remaining = junior + senior - amount;
        let ratio = if exposure == 0 { i128::MAX } else { remaining * BPS / exposure };
        if pending > 0 || remaining < 0 || ratio < i128::from(min_ratio) {
            panic_with_error!(env, ReinsuranceError::SolvencyFloor);
        }
        let key = Self::tranche_key(tranche);
        let balance: i128 = env.storage().instance().get(&key).unwrap_or(0);
        if balance < amount {
            panic_with_error!(env, ReinsuranceError::InsufficientCapital);
        }
        env.storage().instance().set(&key, &(balance - amount));
    }

    pub fn capital(env: Env) -> (i128, i128) {
        (
            env.storage().instance().get(&Key::JuniorCapital).unwrap_or(0),
            env.storage().instance().get(&Key::SeniorCapital).unwrap_or(0),
        )
    }

    fn tranche_key(tranche: CapitalTranche) -> Key {
        match tranche {
            CapitalTranche::JuniorFirstLoss => Key::JuniorCapital,
            CapitalTranche::SeniorReinsurance => Key::SeniorCapital,
        }
    }

    fn credit(env: &Env, key: Key, amount: i128) {
        let current: i128 = env.storage().instance().get(&key).unwrap_or(0);
        env.storage().instance().set(&key, &(current + amount));
    }

    fn require_admin(env: &Env, admin: &Address) {
        admin.require_auth();
        let stored: Address = env
            .storage()
            .instance()
            .get(&Key::Admin)
            .unwrap_or_else(|| panic_with_error!(env, ReinsuranceError::NotInitialized));
        if &stored != admin {
            panic_with_error!(env, ReinsuranceError::Unauthorized);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{testutils::Address as _, testutils::Ledger, Env};

    #[test]
    fn junior_pool_is_fully_depleted_before_senior_absorbs_loss() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_sequence_number(100);
        let admin = Address::generate(&env);
        let oracle = Address::generate(&env);
        let beneficiary = Address::generate(&env);
        let contract_id = env.register(ReinsurancePool, ());
        let client = ReinsurancePoolClient::new(&env, &contract_id);
        client.initialize(&admin, &oracle, &15_000, &7_000);
        client.deposit_capital(&admin, &CapitalTranche::JuniorFirstLoss, &400);
        client.deposit_capital(&admin, &CapitalTranche::SeniorReinsurance, &1_000);
        let policy = client.open_parametric_policy(&admin, &beneficiary, &600, &500, &3);
        let losses = client.trigger_parametric_claim(
            &policy,
            &OracleProof {
                oracle,
                observed_depeg_bps: 800,
                consecutive_ledgers: 4,
                observation_ledger: 100,
            },
        );
        assert_eq!(losses, (400, 200));
        assert_eq!(client.capital(), (0, 800));
    }
}
