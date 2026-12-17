//! Token vesting schedules with configurable cliffs and linear vesting.
#![no_std]

use soroban_sdk::{
    contract, contractclient, contracterror, contractimpl, contracttype, panic_with_error,
    symbol_short,
    xdr::{AccountId, PublicKey, ScAddress, ScVal, ToXdr, Uint256},
    Address, Bytes, BytesN, Env, IntoVal,
};

#[contractclient(name = "TokenClient")]
pub trait TokenInterface {
    fn transfer(env: Env, from: Address, to: Address, amount: i128);
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VestingSchedule {
    pub id: u64,
    pub beneficiary: Address,
    pub start_time: u64,
    pub cliff_duration: u64,
    pub total_duration: u64,
    pub amount: i128,
    pub claimed: i128,
    pub revocable: bool,
    pub revoked_at: Option<u64>,
    /// #388: amount slashed from unvested balance (in base units).
    pub slashed_amount: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MilestoneUnlock {
    pub oracle: Address,
    pub milestone_id: BytesN<32>,
    pub amount: i128,
    pub completed: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimPermitPayload {
    pub version: u32,
    pub contract: Address,
    pub network_id: BytesN<32>,
    pub nonce: u64,
    pub beneficiary: Address,
    pub relayer: Address,
    pub schedule_id: u64,
    pub deadline_ledger: u32,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    InvalidAmount = 4,
    InvalidDuration = 5,
    ScheduleNotFound = 6,
    NotBeneficiary = 7,
    NotRevocable = 8,
    AlreadyRevoked = 9,
    Overflow = 10,
    /// #388: claim is already in progress (reentrancy guard).
    ReentrantClaim = 11,
    /// #388: slash bps exceeds maximum (10_000).
    InvalidSlashBps = 12,
    PermitExpired = 13,
    PermitInvalidOwnerKey = 14,
    MilestoneNotFound = 15,
    MilestoneAlreadyCompleted = 16,
    InvalidMilestoneProof = 17,
}

#[derive(Clone)]
#[contracttype]
enum DataKey {
    Admin,
    Token,
    Treasury,
    NextId,
    Schedule(u64),
    /// #388: reentrancy guard for claim_vested_tokens.
    ClaimInProgress(u64),
    Milestone(u64),
    PermitNonce(Address),
}

#[contract]
pub struct VestingContract;

#[contractimpl]
impl VestingContract {
    /// Initialize the vesting contract with its funding token and refund treasury.
    pub fn initialize(env: Env, admin: Address, token: Address, treasury: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic_with_error!(env, Error::AlreadyInitialized);
        }
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::Treasury, &treasury);
        env.storage().instance().set(&DataKey::NextId, &0u64);
    }

    /// Create and fund a schedule. `start_time` and durations are ledger timestamp seconds.
    /// At the cliff, the beneficiary may claim the linear amount accrued since `start_time`.
    pub fn create_vesting_schedule(
        env: Env,
        admin: Address,
        beneficiary: Address,
        start_time: u64,
        cliff_duration: u64,
        total_duration: u64,
        amount: i128,
        revocable: bool,
    ) -> u64 {
        Self::require_admin(&env, &admin);
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        if total_duration == 0 || cliff_duration > total_duration {
            panic_with_error!(env, Error::InvalidDuration);
        }
        start_time
            .checked_add(total_duration)
            .and_then(|_| start_time.checked_add(cliff_duration))
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));

        let id: u64 = env.storage().instance().get(&DataKey::NextId).unwrap_or(0);
        let next_id = id
            .checked_add(1)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        let schedule = VestingSchedule {
            id,
            beneficiary,
            start_time,
            cliff_duration,
            total_duration,
            amount,
            claimed: 0,
            revocable,
            revoked_at: None,
            slashed_amount: 0, // #388
        };

        // Funding is atomic with recording the schedule: a failed token transfer reverts both.
        let token_address: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        TokenClient::new(&env, &token_address).transfer(
            &admin,
            &env.current_contract_address(),
            &amount,
        );

        env.storage().instance().set(&DataKey::NextId, &next_id);
        env.storage()
            .persistent()
            .set(&DataKey::Schedule(id), &schedule);
        env.events().publish(
            (symbol_short!("created"), admin),
            (id, schedule.beneficiary.clone(), amount),
        );
        id
    }

    /// Attach a performance milestone to a newly funded time-based schedule.
    /// Completion unlocks `milestone_amount` even if the time cliff has not
    /// elapsed; later linear vesting catches up without double counting.
    pub fn create_hybrid_schedule(
        env: Env,
        admin: Address,
        beneficiary: Address,
        start_time: u64,
        cliff_duration: u64,
        total_duration: u64,
        amount: i128,
        revocable: bool,
        oracle: Address,
        milestone_id: BytesN<32>,
        milestone_amount: i128,
    ) -> u64 {
        if milestone_amount <= 0 || milestone_amount > amount {
            panic_with_error!(env, Error::InvalidAmount);
        }
        let id = Self::create_vesting_schedule(
            env.clone(),
            admin,
            beneficiary,
            start_time,
            cliff_duration,
            total_duration,
            amount,
            revocable,
        );
        env.storage().persistent().set(
            &DataKey::Milestone(id),
            &MilestoneUnlock {
                oracle,
                milestone_id,
                amount: milestone_amount,
                completed: false,
            },
        );
        id
    }

    /// Record an authenticated oracle attestation for a configured milestone.
    pub fn complete_milestone(
        env: Env,
        oracle: Address,
        schedule_id: u64,
        milestone_id: BytesN<32>,
    ) {
        oracle.require_auth();
        let mut milestone: MilestoneUnlock = env
            .storage()
            .persistent()
            .get(&DataKey::Milestone(schedule_id))
            .unwrap_or_else(|| panic_with_error!(env, Error::MilestoneNotFound));
        if milestone.oracle != oracle || milestone.milestone_id != milestone_id {
            panic_with_error!(env, Error::InvalidMilestoneProof);
        }
        if milestone.completed {
            panic_with_error!(env, Error::MilestoneAlreadyCompleted);
        }
        milestone.completed = true;
        env.storage()
            .persistent()
            .set(&DataKey::Milestone(schedule_id), &milestone);
        env.events().publish(
            (symbol_short!("milestone"), oracle),
            (schedule_id, milestone_id, milestone.amount),
        );
    }

    /// Claim all currently vested but previously unclaimed tokens for one schedule.
    /// #388: guarded against reentrancy via a TemporaryStorage mutex flag.
    pub fn claim_vested_tokens(env: Env, beneficiary: Address, schedule_id: u64) -> i128 {
        beneficiary.require_auth();
        Self::claim(&env, &beneficiary, schedule_id)
    }

    /// Relay a beneficiary claim using a domain-separated, single-use permit.
    pub fn claim_with_permit(
        env: Env,
        beneficiary: Address,
        relayer: Address,
        schedule_id: u64,
        deadline_ledger: u32,
        signature: BytesN<64>,
    ) -> i128 {
        relayer.require_auth();
        if env.ledger().sequence() > deadline_ledger {
            panic_with_error!(env, Error::PermitExpired);
        }
        let nonce_key = DataKey::PermitNonce(beneficiary.clone());
        let nonce: u64 = env.storage().persistent().get(&nonce_key).unwrap_or(0);
        let payload = ClaimPermitPayload {
            version: 1,
            contract: env.current_contract_address(),
            network_id: env.ledger().network_id(),
            nonce,
            beneficiary: beneficiary.clone(),
            relayer,
            schedule_id,
            deadline_ledger,
        };
        let digest: Bytes = env.crypto().sha256(&payload.to_xdr(&env)).into();
        let public_key = Self::account_public_key(&env, &beneficiary)
            .unwrap_or_else(|| panic_with_error!(env, Error::PermitInvalidOwnerKey));
        env.crypto().ed25519_verify(&public_key, &digest, &signature);
        let next_nonce = nonce
            .checked_add(1)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage().persistent().set(&nonce_key, &next_nonce);
        Self::claim(&env, &beneficiary, schedule_id)
    }

    pub fn permit_nonce(env: Env, beneficiary: Address) -> u64 {
        env.storage()
            .persistent()
            .get(&DataKey::PermitNonce(beneficiary))
            .unwrap_or(0)
    }

    fn claim(env: &Env, beneficiary: &Address, schedule_id: u64) -> i128 {

        // #388: reentrancy guard
        let guard_key = DataKey::ClaimInProgress(schedule_id);
        if env.storage().temporary().has(&guard_key) {
            panic_with_error!(env, Error::ReentrantClaim);
        }
        env.storage().temporary().set(&guard_key, &true);

        let mut schedule = Self::schedule(env, schedule_id);
        if schedule.beneficiary != *beneficiary {
            env.storage().temporary().remove(&guard_key);
            panic_with_error!(env, Error::NotBeneficiary);
        }

        let vested = Self::vested_at(env, &schedule, env.ledger().timestamp());
        let claimable = vested.saturating_sub(schedule.claimed);
        if claimable > 0 {
            schedule.claimed = schedule
                .claimed
                .checked_add(claimable)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
            Self::transfer_from_contract(env, beneficiary, claimable);
            env.storage()
                .persistent()
                .set(&DataKey::Schedule(schedule_id), &schedule);
            env.events().publish(
                (symbol_short!("claimed"), beneficiary.clone()),
                (schedule_id, claimable),
            );
        }

        env.storage().temporary().remove(&guard_key);
        claimable
    }

    /// #388: Slash unvested tokens by `bps` basis points (100 = 1%).
    /// Slashed tokens are transferred to the governance treasury, not destroyed.
    /// `reason_hash` is a governance proposal ID for auditability.
    pub fn slash(
        env: Env,
        admin: Address,
        schedule_id: u64,
        reason_hash: soroban_sdk::BytesN<32>,
        bps: u32,
    ) -> i128 {
        Self::require_admin(&env, &admin);
        if bps > 10_000 {
            panic_with_error!(env, Error::InvalidSlashBps);
        }

        let mut schedule = Self::schedule(&env, schedule_id);
        // Revoke already returned the unvested balance to the treasury.
        if schedule.revoked_at.is_some() {
            panic_with_error!(env, Error::AlreadyRevoked);
        }
        let now = env.ledger().timestamp();
        let vested = Self::vested_at(&env, &schedule, now);
        let unvested = schedule.amount.saturating_sub(vested);

        // Slash only the unvested portion.
        let slash_amount = (unvested as u128 * bps as u128 / 10_000u128) as i128;
        if slash_amount <= 0 {
            return 0;
        }

        schedule.slashed_amount = schedule
            .slashed_amount
            .checked_add(slash_amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        // Reduce total amount so future vesting reflects the slash.
        schedule.amount = schedule
            .amount
            .checked_sub(slash_amount)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));

        env.storage()
            .persistent()
            .set(&DataKey::Schedule(schedule_id), &schedule);

        // Transfer slashed tokens to the governance treasury.
        let treasury: Address = env.storage().instance().get(&DataKey::Treasury).unwrap();
        Self::transfer_from_contract(&env, &treasury, slash_amount);

        env.events().publish(
            (symbol_short!("slashed"), admin),
            (schedule_id, slash_amount, reason_hash),
        );

        slash_amount
    }

    /// Revoke an active schedule and return its unvested balance to the treasury.
    /// Any vested amount remains claimable by the beneficiary.
    pub fn revoke_vesting_schedule(env: Env, admin: Address, schedule_id: u64) -> i128 {
        Self::require_admin(&env, &admin);
        let mut schedule = Self::schedule(&env, schedule_id);
        if !schedule.revocable {
            panic_with_error!(env, Error::NotRevocable);
        }
        if schedule.revoked_at.is_some() {
            panic_with_error!(env, Error::AlreadyRevoked);
        }

        let now = env.ledger().timestamp();
        let vested = Self::vested_at(&env, &schedule, now);
        let refund = schedule.amount - vested;
        schedule.revoked_at = Some(now);
        env.storage()
            .persistent()
            .set(&DataKey::Schedule(schedule_id), &schedule);
        if refund > 0 {
            let treasury: Address = env.storage().instance().get(&DataKey::Treasury).unwrap();
            Self::transfer_from_contract(&env, &treasury, refund);
        }
        env.events()
            .publish((symbol_short!("revoked"), admin), (schedule_id, refund));
        refund
    }

    pub fn get_vesting_schedule(env: Env, schedule_id: u64) -> VestingSchedule {
        Self::schedule(&env, schedule_id)
    }

    pub fn version(_env: Env) -> u64 {
        1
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

    fn schedule(env: &Env, id: u64) -> VestingSchedule {
        env.storage()
            .persistent()
            .get(&DataKey::Schedule(id))
            .unwrap_or_else(|| panic_with_error!(env, Error::ScheduleNotFound))
    }

    fn vested_at(env: &Env, schedule: &VestingSchedule, now: u64) -> i128 {
        let effective_now = schedule
            .revoked_at
            .map(|at| core::cmp::min(now, at))
            .unwrap_or(now);
        let cliff_at = schedule
            .start_time
            .checked_add(schedule.cliff_duration)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        let milestone_vested = env
            .storage()
            .persistent()
            .get::<_, MilestoneUnlock>(&DataKey::Milestone(schedule.id))
            .filter(|milestone| milestone.completed)
            .map(|milestone| milestone.amount)
            .unwrap_or(0);
        if effective_now < cliff_at || effective_now < schedule.start_time {
            return core::cmp::min(milestone_vested, schedule.amount);
        }
        let elapsed = core::cmp::min(effective_now - schedule.start_time, schedule.total_duration);
        // Vest on the original curve; a slash only removes unvested tokens, so cap at the remaining amount.
        let numerator = (schedule.amount + schedule.slashed_amount)
            .checked_mul(elapsed as i128)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        let linear_vested = core::cmp::min(
            numerator / schedule.total_duration as i128,
            schedule.amount,
        );
        core::cmp::max(linear_vested, core::cmp::min(milestone_vested, schedule.amount))
    }

    fn account_public_key(env: &Env, owner: &Address) -> Option<BytesN<32>> {
        match ScVal::from(owner.clone()) {
            ScVal::Address(ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(
                Uint256(key),
            )))) => Some(BytesN::from_array(env, &key)),
            _ => None,
        }
    }

    fn transfer_from_contract(env: &Env, to: &Address, amount: i128) {
        let token_address: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let contract_address = env.current_contract_address();
        env.authorize_as_current_contract(soroban_sdk::vec![
            env,
            soroban_sdk::auth::InvokerContractAuthEntry::Contract(
                soroban_sdk::auth::SubContractInvocation {
                    context: soroban_sdk::auth::ContractContext {
                        contract: token_address.clone(),
                        fn_name: soroban_sdk::Symbol::new(env, "transfer"),
                        args: (contract_address.clone(), to.clone(), amount).into_val(env),
                    },
                    sub_invocations: soroban_sdk::vec![env],
                },
            ),
        ]);
        TokenClient::new(env, &token_address).transfer(&contract_address, to, &amount);
    }
}

pub mod grant_vault;

#[cfg(test)]
mod test;
