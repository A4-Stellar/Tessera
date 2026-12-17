//! Court-order partial balance freeze and dual-control forced clawback
//! with governance guardian approval and dispute timelock window (Issue #542).

use soroban_sdk::{contracttype, panic_with_error, symbol_short, Address, BytesN, Env, String};

use crate::{stock_split, DataKey, Error};

/// Court-order partial balance freeze record for a single holder.
/// Frozen shares remain part of `balance(account)` (preserving dividend
/// eligibility) while restricting transferable balance to
/// `balance - frozen_amount`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartialFreezeRecord {
    pub account: Address,
    pub frozen_amount: i128,
    pub case_id_hash: BytesN<32>,
    pub updated_at_ledger: u32,
}

/// Lifecycle state of a dual-control forced clawback proposal.
#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClawbackStatus {
    Proposed = 0,
    Approved = 1,
    Executed = 2,
    Cancelled = 3,
}

/// Dual-control clawback configuration: governance guardian + dispute timelock.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClawbackConfig {
    pub governance_guardian: Address,
    pub dispute_timelock_ledgers: u32,
}

/// Auditable forced clawback proposal tied to an off-chain legal order CID.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClawbackProposal {
    pub id: u64,
    pub from: Address,
    pub to: Address,
    pub amount: i128,
    pub legal_order_cid: String,
    pub proposer: Address,
    pub proposed_at_ledger: u32,
    pub guardian_approved: bool,
    pub approved_at_ledger: u32,
    pub executable_at_ledger: u32,
    pub status: ClawbackStatus,
}

pub(crate) fn frozen_balance(env: &Env, account: &Address) -> i128 {
    env.storage()
        .persistent()
        .get::<DataKey, PartialFreezeRecord>(&DataKey::PartialFreeze(account.clone()))
        .map(|rec| rec.frozen_amount)
        .unwrap_or(0)
}

pub(crate) fn available_balance(env: &Env, account: &Address, total_balance: i128) -> i128 {
    let frozen = frozen_balance(env, account);
    total_balance.saturating_sub(frozen).max(0)
}

pub(crate) fn get_freeze_record(env: &Env, account: &Address) -> Option<PartialFreezeRecord> {
    env.storage()
        .persistent()
        .get(&DataKey::PartialFreeze(account.clone()))
}

pub(crate) fn freeze_partial(
    env: &Env,
    account: &Address,
    frozen_amount: i128,
    case_id_hash: BytesN<32>,
    current_balance: i128,
) {
    if frozen_amount < 0 {
        panic_with_error!(env, Error::InvalidAmount);
    }
    if frozen_amount > current_balance {
        panic_with_error!(env, Error::InsufficientBalance);
    }
    if frozen_amount > 0 && case_id_hash == BytesN::from_array(env, &[0u8; 32]) {
        panic_with_error!(env, Error::InvalidCaseId);
    }

    let record = PartialFreezeRecord {
        account: account.clone(),
        frozen_amount,
        case_id_hash: case_id_hash.clone(),
        updated_at_ledger: env.ledger().sequence(),
    };
    env.storage()
        .persistent()
        .set(&DataKey::PartialFreeze(account.clone()), &record);

    env.events().publish(
        (symbol_short!("freeze"), account.clone()),
        (frozen_amount, case_id_hash),
    );
}

pub(crate) fn configure_clawback(
    env: &Env,
    governance_guardian: Address,
    dispute_timelock_ledgers: u32,
) {
    if dispute_timelock_ledgers == 0 {
        panic_with_error!(env, Error::InvalidTimelockDelay);
    }
    let cfg = ClawbackConfig {
        governance_guardian: governance_guardian.clone(),
        dispute_timelock_ledgers,
    };
    env.storage()
        .instance()
        .set(&DataKey::ClawbackConfig, &cfg);
    env.events().publish(
        (symbol_short!("clwcfg"), governance_guardian),
        dispute_timelock_ledgers,
    );
}

pub(crate) fn get_config(env: &Env) -> Option<ClawbackConfig> {
    env.storage().instance().get(&DataKey::ClawbackConfig)
}

pub(crate) fn get_proposal(env: &Env, proposal_id: u64) -> Option<ClawbackProposal> {
    env.storage()
        .persistent()
        .get(&DataKey::ClawbackProposal(proposal_id))
}

pub(crate) fn propose_clawback(
    env: &Env,
    proposer: &Address,
    from: Address,
    to: Address,
    amount: i128,
    legal_order_cid: String,
    from_balance: i128,
) -> u64 {
    if get_config(env).is_none() {
        panic_with_error!(env, Error::ClawbackNotConfigured);
    }
    if amount <= 0 || from == to || legal_order_cid.is_empty() {
        panic_with_error!(env, Error::InvalidAmount);
    }
    if from_balance < amount {
        panic_with_error!(env, Error::InsufficientBalance);
    }

    let id: u64 = env
        .storage()
        .instance()
        .get(&DataKey::NextClawbackId)
        .unwrap_or(0);
    env.storage()
        .instance()
        .set(&DataKey::NextClawbackId, &(id + 1));

    let proposal = ClawbackProposal {
        id,
        from: from.clone(),
        to: to.clone(),
        amount,
        legal_order_cid: legal_order_cid.clone(),
        proposer: proposer.clone(),
        proposed_at_ledger: env.ledger().sequence(),
        guardian_approved: false,
        approved_at_ledger: 0,
        executable_at_ledger: 0,
        status: ClawbackStatus::Proposed,
    };
    env.storage()
        .persistent()
        .set(&DataKey::ClawbackProposal(id), &proposal);

    env.events().publish(
        (symbol_short!("clwprop"), id),
        (from, to, amount, legal_order_cid),
    );
    id
}

pub(crate) fn approve_clawback(env: &Env, guardian: &Address, proposal_id: u64) {
    let cfg = get_config(env).unwrap_or_else(|| panic_with_error!(env, Error::ClawbackNotConfigured));
    guardian.require_auth();
    if *guardian != cfg.governance_guardian {
        panic_with_error!(env, Error::Unauthorized);
    }

    let mut proposal =
        get_proposal(env, proposal_id).unwrap_or_else(|| panic_with_error!(env, Error::ClawbackNotFound));
    if proposal.status != ClawbackStatus::Proposed {
        panic_with_error!(env, Error::InvalidClawbackState);
    }

    let now = env.ledger().sequence();
    let executable_at = now.saturating_add(cfg.dispute_timelock_ledgers);
    proposal.guardian_approved = true;
    proposal.approved_at_ledger = now;
    proposal.executable_at_ledger = executable_at;
    proposal.status = ClawbackStatus::Approved;

    env.storage()
        .persistent()
        .set(&DataKey::ClawbackProposal(proposal_id), &proposal);
    env.events().publish(
        (symbol_short!("clwappr"), proposal_id),
        (guardian.clone(), executable_at),
    );
}

pub(crate) fn cancel_clawback(env: &Env, caller: &Address, admin: &Address, proposal_id: u64) {
    let cfg = get_config(env).unwrap_or_else(|| panic_with_error!(env, Error::ClawbackNotConfigured));
    caller.require_auth();
    if caller != admin && *caller != cfg.governance_guardian {
        panic_with_error!(env, Error::Unauthorized);
    }

    let mut proposal =
        get_proposal(env, proposal_id).unwrap_or_else(|| panic_with_error!(env, Error::ClawbackNotFound));
    if proposal.status != ClawbackStatus::Proposed && proposal.status != ClawbackStatus::Approved {
        panic_with_error!(env, Error::InvalidClawbackState);
    }

    proposal.status = ClawbackStatus::Cancelled;
    env.storage()
        .persistent()
        .set(&DataKey::ClawbackProposal(proposal_id), &proposal);
    env.events()
        .publish((symbol_short!("clwcncl"), proposal_id), caller.clone());
}

pub(crate) fn execute_clawback(env: &Env, caller: &Address, admin: &Address, proposal_id: u64) {
    let cfg = get_config(env).unwrap_or_else(|| panic_with_error!(env, Error::ClawbackNotConfigured));
    caller.require_auth();
    if caller != admin && *caller != cfg.governance_guardian {
        panic_with_error!(env, Error::Unauthorized);
    }

    let mut proposal =
        get_proposal(env, proposal_id).unwrap_or_else(|| panic_with_error!(env, Error::ClawbackNotFound));
    if proposal.status != ClawbackStatus::Approved || !proposal.guardian_approved {
        panic_with_error!(env, Error::ClawbackNotApproved);
    }
    if env.ledger().sequence() < proposal.executable_at_ledger {
        panic_with_error!(env, Error::ClawbackTimelockActive);
    }

    let from_balance = stock_split::effective_balance(env, &proposal.from);
    if from_balance < proposal.amount {
        panic_with_error!(env, Error::InsufficientBalance);
    }
    let to_balance = stock_split::effective_balance(env, &proposal.to);
    let new_to_balance = to_balance
        .checked_add(proposal.amount)
        .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
    let new_from_balance = from_balance - proposal.amount;

    // Move shares directly without altering total_supply.
    stock_split::set_balance(env, &proposal.from, new_from_balance);
    stock_split::set_balance(env, &proposal.to, new_to_balance);

    // Maintain invariant: 0 <= frozen_balance <= balance.
    if let Some(mut freeze_rec) = get_freeze_record(env, &proposal.from) {
        if freeze_rec.frozen_amount > new_from_balance {
            freeze_rec.frozen_amount = new_from_balance;
            freeze_rec.updated_at_ledger = env.ledger().sequence();
            env.storage().persistent().set(
                &DataKey::PartialFreeze(proposal.from.clone()),
                &freeze_rec,
            );
        }
    }

    proposal.status = ClawbackStatus::Executed;
    env.storage()
        .persistent()
        .set(&DataKey::ClawbackProposal(proposal_id), &proposal);

    env.events().publish(
        (symbol_short!("clawback"), proposal_id),
        (
            proposal.from,
            proposal.to,
            proposal.amount,
            proposal.legal_order_cid,
        ),
    );
}
