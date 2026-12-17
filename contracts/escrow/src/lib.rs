//! Issue #86 - multi-party threshold escrow (buyer / seller / inspector) with
//! ledger-window timeouts.
//!
//! Flow: the buyer funds the escrow in `create_escrow`. Each party calls
//! `approve_release`; once `threshold` distinct approvals are recorded AND the
//! inspector has approved, the funds are paid to the seller. If the inspector
//! has not approved by `inspection_deadline` (current ledger + a configurable
//! window), anyone may call `refund` and the funds return to the buyer.
//! Buyer or seller may `raise_dispute`, which freezes release; the inspector
//! settles it with `resolve_dispute`, and if nobody does within
//! `dispute_window` ledgers `refund` returns the funds to the buyer.
#![no_std]

pub mod oracle_verifier;

use oracle_verifier::{InspectorOracle, InspectorSignature, MilestoneAttestation};
use soroban_sdk::{
    auth::{ContractContext, InvokerContractAuthEntry, SubContractInvocation},
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, token,
    vec, Address, Env, IntoVal, Symbol, Val, Vec,
};

pub const MAX_RETAINAGE_BPS: u32 = 5_000;
const BPS_DENOMINATOR: i128 = 10_000;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    NotFound = 1,
    InvalidAmount = 2,
    InvalidThreshold = 3,
    InvalidWindow = 4,
    NotParty = 5,
    AlreadyApproved = 6,
    NotOpen = 7,
    Disputed = 8,
    DeadlinePassed = 9,
    NotRefundable = 10,
    NotDisputed = 11,
    NotInspector = 12,
    DuplicateParties = 13,
    InvalidMilestones = 14,
    InvalidRetainage = 15,
    InvalidInvestors = 16,
    InsufficientOracleSignatures = 17,
    DuplicateOracleSignature = 18,
    UnknownInspectorOracle = 19,
    InvalidMilestoneOrder = 20,
    MilestoneNotApproved = 21,
    DeadlineNotBreached = 22,
    LiquidationVaultRequired = 23,
    Overflow = 24,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Status {
    Open,
    Disputed,
    Released,
    Refunded,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Escrow {
    pub buyer: Address,
    pub seller: Address,
    pub inspector: Address,
    pub token: Address,
    pub amount: i128,
    /// Distinct approvals required to release to the seller (2 or 3).
    pub threshold: u32,
    pub approvals: Vec<Address>,
    /// Ledger sequence after which a missing inspector approval means refund.
    pub inspection_deadline: u32,
    /// Ledgers granted to resolve a dispute before it becomes refundable.
    pub dispute_window: u32,
    /// Set when a dispute is raised; refundable once the ledger passes it.
    pub dispute_deadline: u32,
    pub status: Status,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MilestoneStatus {
    Pending,
    Released,
    Breached,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MilestoneTranche {
    pub amount: i128,
    pub deadline: u32,
    pub status: MilestoneStatus,
    pub disbursed: i128,
    pub retained: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvestorShare {
    pub investor: Address,
    pub contribution: i128,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BreachFallback {
    EmergencyLiquidation,
    ProRataRefund,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MilestoneEscrowStatus {
    Active,
    Completed,
    Liquidated,
    Refunded,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MilestoneEscrow {
    pub id: u32,
    pub developer: Address,
    pub token: Address,
    pub total_funded: i128,
    pub retainage_bps: u32,
    pub retainage_held: i128,
    pub total_disbursed: i128,
    pub milestones: Vec<MilestoneTranche>,
    pub next_milestone: u32,
    pub inspectors: Vec<InspectorOracle>,
    pub oracle_threshold: u32,
    pub investors: Vec<InvestorShare>,
    pub breach_fallback: BreachFallback,
    pub liquidation_vault: Option<Address>,
    pub status: MilestoneEscrowStatus,
}

#[contracttype]
enum DataKey {
    Count,
    Escrow(u32),
    MilestoneCount,
    MilestoneEscrow(u32),
}

#[contract]
pub struct EscrowContract;

#[contractimpl]
impl EscrowContract {
    /// Create and fund an escrow. `inspection_window` and `dispute_window`
    /// are ledger counts. Returns the escrow id.
    #[allow(clippy::too_many_arguments)]
    pub fn create_escrow(
        env: Env,
        buyer: Address,
        seller: Address,
        inspector: Address,
        token: Address,
        amount: i128,
        threshold: u32,
        inspection_window: u32,
        dispute_window: u32,
    ) -> u32 {
        buyer.require_auth();
        if amount <= 0 {
            panic_with_error!(env, Error::InvalidAmount);
        }
        if !(2..=3).contains(&threshold) {
            panic_with_error!(env, Error::InvalidThreshold);
        }
        if inspection_window == 0 || dispute_window == 0 {
            panic_with_error!(env, Error::InvalidWindow);
        }
        if buyer == seller || buyer == inspector || seller == inspector {
            panic_with_error!(env, Error::DuplicateParties);
        }
        token::Client::new(&env, &token).transfer(&buyer, &env.current_contract_address(), &amount);

        let id: u32 = env.storage().instance().get(&DataKey::Count).unwrap_or(0);
        env.storage().instance().set(&DataKey::Count, &(id + 1));
        let deadline = env
            .ledger()
            .sequence()
            .checked_add(inspection_window)
            .unwrap_or_else(|| panic_with_error!(env, Error::InvalidWindow));
        let e = Escrow {
            buyer: buyer.clone(),
            seller,
            inspector,
            token,
            amount,
            threshold,
            approvals: Vec::new(&env),
            inspection_deadline: deadline,
            dispute_window,
            dispute_deadline: 0,
            status: Status::Open,
        };
        env.storage().persistent().set(&DataKey::Escrow(id), &e);
        env.events()
            .publish((symbol_short!("created"), id), (buyer, amount, deadline));
        id
    }

    /// Record `signer`'s approval; releases to the seller when the threshold
    /// is met and the inspector has signed. After the inspection deadline no
    /// further approvals are accepted unless the inspector already approved.
    pub fn approve_release(env: Env, id: u32, signer: Address) {
        signer.require_auth();
        let mut e = Self::load(&env, id);
        Self::require_open(&env, &e);
        if signer != e.buyer && signer != e.seller && signer != e.inspector {
            panic_with_error!(env, Error::NotParty);
        }
        if e.approvals.contains(&signer) {
            panic_with_error!(env, Error::AlreadyApproved);
        }
        if env.ledger().sequence() > e.inspection_deadline && !e.approvals.contains(&e.inspector) {
            panic_with_error!(env, Error::DeadlinePassed);
        }
        e.approvals.push_back(signer.clone());
        env.events().publish((symbol_short!("approved"), id), signer);

        if e.approvals.len() >= e.threshold && e.approvals.contains(&e.inspector) {
            e.status = Status::Released;
            Self::pay(&env, &e, &e.seller);
            env.events().publish((symbol_short!("released"), id), e.amount);
        }
        env.storage().persistent().set(&DataKey::Escrow(id), &e);
    }

    /// Buyer or seller freezes release and starts the dispute window.
    pub fn raise_dispute(env: Env, id: u32, party: Address) {
        party.require_auth();
        let mut e = Self::load(&env, id);
        Self::require_open(&env, &e);
        if party != e.buyer && party != e.seller {
            panic_with_error!(env, Error::NotParty);
        }
        e.status = Status::Disputed;
        e.dispute_deadline = env
            .ledger()
            .sequence()
            .checked_add(e.dispute_window)
            .unwrap_or_else(|| panic_with_error!(env, Error::InvalidWindow));
        env.storage().persistent().set(&DataKey::Escrow(id), &e);
        env.events().publish((symbol_short!("disputed"), id), party);
    }

    /// Inspector settles a dispute (before the dispute window lapses).
    pub fn resolve_dispute(env: Env, id: u32, inspector: Address, release_to_seller: bool) {
        inspector.require_auth();
        let mut e = Self::load(&env, id);
        if e.status != Status::Disputed {
            panic_with_error!(env, Error::NotDisputed);
        }
        if inspector != e.inspector {
            panic_with_error!(env, Error::NotInspector);
        }
        if env.ledger().sequence() > e.dispute_deadline {
            panic_with_error!(env, Error::DeadlinePassed);
        }
        let to = if release_to_seller {
            e.seller.clone()
        } else {
            e.buyer.clone()
        };
        e.status = if release_to_seller {
            Status::Released
        } else {
            Status::Refunded
        };
        Self::pay(&env, &e, &to);
        env.storage().persistent().set(&DataKey::Escrow(id), &e);
        env.events()
            .publish((symbol_short!("resolved"), id), release_to_seller);
    }

    /// Return funds to the buyer. Permissionless, but only valid once a
    /// deadline has lapsed: the inspection deadline with no inspector
    /// approval, or the dispute deadline of an unresolved dispute.
    pub fn refund(env: Env, id: u32) {
        let mut e = Self::load(&env, id);
        let now = env.ledger().sequence();
        let ok = match e.status {
            Status::Open => now > e.inspection_deadline && !e.approvals.contains(&e.inspector),
            Status::Disputed => now > e.dispute_deadline,
            _ => false,
        };
        if !ok {
            panic_with_error!(env, Error::NotRefundable);
        }
        e.status = Status::Refunded;
        Self::pay(&env, &e, &e.buyer);
        env.storage().persistent().set(&DataKey::Escrow(id), &e);
        env.events().publish((symbol_short!("refunded"), id), e.amount);
    }

    pub fn get_escrow(env: Env, id: u32) -> Escrow {
        Self::load(&env, id)
    }

    // ---- issue #546: milestone-based RWA construction escrow ----

    /// Create and fund a multi-tranche construction `MilestoneEscrow` with M
    /// ordered drawdowns, `k-of-n` independent inspector oracles, a retainage
    /// holdback percentage (`retainage_bps`), and an automated deadline breach
    /// fallback (`EmergencyLiquidation` or `ProRataRefund`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_milestone_escrow(
        env: Env,
        funder: Address,
        developer: Address,
        token: Address,
        milestone_amounts: Vec<i128>,
        milestone_deadlines: Vec<u32>,
        retainage_bps: u32,
        inspectors: Vec<InspectorOracle>,
        oracle_threshold: u32,
        investors: Vec<InvestorShare>,
        breach_fallback: BreachFallback,
        liquidation_vault: Option<Address>,
    ) -> u32 {
        funder.require_auth();
        if milestone_amounts.is_empty() || milestone_amounts.len() != milestone_deadlines.len() {
            panic_with_error!(env, Error::InvalidMilestones);
        }
        if retainage_bps > MAX_RETAINAGE_BPS {
            panic_with_error!(env, Error::InvalidRetainage);
        }
        if inspectors.is_empty() || oracle_threshold == 0 || oracle_threshold > inspectors.len() {
            panic_with_error!(env, Error::InvalidThreshold);
        }
        // Reject duplicate inspector oracle addresses or public keys.
        for i in 0..inspectors.len() {
            let a = inspectors.get(i).unwrap();
            for j in (i + 1)..inspectors.len() {
                let b = inspectors.get(j).unwrap();
                if a.oracle == b.oracle || a.public_key == b.public_key {
                    panic_with_error!(env, Error::DuplicateParties);
                }
            }
        }
        if breach_fallback == BreachFallback::EmergencyLiquidation && liquidation_vault.is_none() {
            panic_with_error!(env, Error::LiquidationVaultRequired);
        }

        let now = env.ledger().sequence();
        let mut total_funded: i128 = 0;
        let mut prev_deadline: u32 = now;
        let mut milestones = Vec::new(&env);
        for i in 0..milestone_amounts.len() {
            let amt = milestone_amounts.get(i).unwrap();
            let dl = milestone_deadlines.get(i).unwrap();
            if amt <= 0 || dl <= prev_deadline {
                panic_with_error!(env, Error::InvalidMilestones);
            }
            prev_deadline = dl;
            total_funded = total_funded
                .checked_add(amt)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
            milestones.push_back(MilestoneTranche {
                amount: amt,
                deadline: dl,
                status: MilestoneStatus::Pending,
                disbursed: 0,
                retained: 0,
            });
        }

        if investors.is_empty() {
            panic_with_error!(env, Error::InvalidInvestors);
        }
        let mut investor_sum: i128 = 0;
        for inv in investors.iter() {
            if inv.contribution <= 0 {
                panic_with_error!(env, Error::InvalidInvestors);
            }
            investor_sum = investor_sum
                .checked_add(inv.contribution)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        }
        if investor_sum != total_funded {
            panic_with_error!(env, Error::InvalidInvestors);
        }

        token::Client::new(&env, &token).transfer(
            &funder,
            &env.current_contract_address(),
            &total_funded,
        );

        let id: u32 = env
            .storage()
            .instance()
            .get(&DataKey::MilestoneCount)
            .unwrap_or(0);
        let next_id = id
            .checked_add(1)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        env.storage()
            .instance()
            .set(&DataKey::MilestoneCount, &next_id);

        let escrow = MilestoneEscrow {
            id,
            developer: developer.clone(),
            token,
            total_funded,
            retainage_bps,
            retainage_held: 0,
            total_disbursed: 0,
            milestones,
            next_milestone: 0,
            inspectors,
            oracle_threshold,
            investors,
            breach_fallback,
            liquidation_vault,
            status: MilestoneEscrowStatus::Active,
        };
        env.storage()
            .persistent()
            .set(&DataKey::MilestoneEscrow(id), &escrow);
        env.events().publish(
            (symbol_short!("mscreat"), id),
            (developer, total_funded, retainage_bps),
        );
        id
    }

    /// Release the next ordered milestone drawdown once `k-of-n` independent
    /// inspector oracles sign an approving [`MilestoneAttestation`].
    ///
    /// Holds back `retainage_bps` on each drawdown and automatically releases
    /// all accumulated retainage upon completion of the final milestone.
    /// Returns `(tranche_payout, retainage_released)`.
    pub fn drawdown_milestone(
        env: Env,
        id: u32,
        attestation: MilestoneAttestation,
        signatures: Vec<InspectorSignature>,
    ) -> (i128, i128) {
        let mut escrow = Self::load_milestone(&env, id);
        if escrow.status != MilestoneEscrowStatus::Active {
            panic_with_error!(env, Error::NotOpen);
        }
        if attestation.escrow_id != id || attestation.milestone_index != escrow.next_milestone {
            panic_with_error!(env, Error::InvalidMilestoneOrder);
        }
        let mut tranche = escrow
            .milestones
            .get(escrow.next_milestone)
            .unwrap_or_else(|| panic_with_error!(env, Error::InvalidMilestoneOrder));
        if env.ledger().sequence() > tranche.deadline {
            panic_with_error!(env, Error::DeadlinePassed);
        }

        // Verify k-of-n Ed25519 signatures from independent registered inspectors.
        oracle_verifier::verify_quorum(
            &env,
            &escrow.inspectors,
            escrow.oracle_threshold,
            &attestation,
            &signatures,
        );

        if !attestation.approved {
            panic_with_error!(env, Error::MilestoneNotApproved);
        }

        let retained = tranche
            .amount
            .checked_mul(i128::from(escrow.retainage_bps))
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow))
            / BPS_DENOMINATOR;
        let payout = tranche
            .amount
            .checked_sub(retained)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));

        tranche.status = MilestoneStatus::Released;
        tranche.disbursed = payout;
        tranche.retained = retained;
        escrow.milestones.set(escrow.next_milestone, tranche);

        escrow.retainage_held = escrow
            .retainage_held
            .checked_add(retained)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
        escrow.next_milestone = escrow
            .next_milestone
            .checked_add(1)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));

        let mut retainage_released: i128 = 0;
        let total_transfer = if escrow.next_milestone == escrow.milestones.len() {
            retainage_released = escrow.retainage_held;
            escrow.retainage_held = 0;
            escrow.status = MilestoneEscrowStatus::Completed;
            payout
                .checked_add(retainage_released)
                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow))
        } else {
            payout
        };

        escrow.total_disbursed = escrow
            .total_disbursed
            .checked_add(total_transfer)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));

        Self::pay_token(&env, &escrow.token, &escrow.developer, total_transfer);
        env.storage()
            .persistent()
            .set(&DataKey::MilestoneEscrow(id), &escrow);
        env.events().publish(
            (symbol_short!("msdraw"), id),
            (attestation.milestone_index, payout, retainage_released),
        );
        (payout, retainage_released)
    }

    /// Permissionless deadline-breach trigger: once the current pending
    /// milestone's deadline has passed, routes all remaining unspent funds plus
    /// accumulated retainage into either the configured `emergency-liquidation`
    /// vault or pro-rata investor refunds.
    pub fn trigger_deadline_breach(env: Env, id: u32) -> i128 {
        let mut escrow = Self::load_milestone(&env, id);
        if escrow.status != MilestoneEscrowStatus::Active {
            panic_with_error!(env, Error::NotOpen);
        }
        let current = escrow
            .milestones
            .get(escrow.next_milestone)
            .unwrap_or_else(|| panic_with_error!(env, Error::InvalidMilestoneOrder));
        if env.ledger().sequence() <= current.deadline {
            panic_with_error!(env, Error::DeadlineNotBreached);
        }

        let remaining = escrow
            .total_funded
            .checked_sub(escrow.total_disbursed)
            .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));

        for idx in escrow.next_milestone..escrow.milestones.len() {
            let mut m = escrow.milestones.get(idx).unwrap();
            m.status = MilestoneStatus::Breached;
            escrow.milestones.set(idx, m);
        }
        escrow.retainage_held = 0;

        match escrow.breach_fallback {
            BreachFallback::EmergencyLiquidation => {
                let vault = escrow
                    .liquidation_vault
                    .clone()
                    .unwrap_or_else(|| panic_with_error!(env, Error::LiquidationVaultRequired));
                escrow.status = MilestoneEscrowStatus::Liquidated;
                if remaining > 0 {
                    Self::pay_token(&env, &escrow.token, &vault, remaining);
                    // Notify the isolated emergency-liquidation contract via cross-contract call.
                    let me = env.current_contract_address();
                    let args: Vec<Val> = (me, id, escrow.token.clone(), remaining).into_val(&env);
                    let _: () = env.invoke_contract(
                        &vault,
                        &Symbol::new(&env, "absorb_escrow_breach"),
                        args,
                    );
                }
            }
            BreachFallback::ProRataRefund => {
                escrow.status = MilestoneEscrowStatus::Refunded;
                if remaining > 0 {
                    let count = escrow.investors.len();
                    let mut distributed: i128 = 0;
                    for i in 0..count {
                        let inv = escrow.investors.get(i).unwrap();
                        let share = if i + 1 == count {
                            remaining
                                .checked_sub(distributed)
                                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow))
                        } else {
                            remaining
                                .checked_mul(inv.contribution)
                                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow))
                                / escrow.total_funded
                        };
                        if share > 0 {
                            Self::pay_token(&env, &escrow.token, &inv.investor, share);
                            distributed = distributed
                                .checked_add(share)
                                .unwrap_or_else(|| panic_with_error!(env, Error::Overflow));
                        }
                    }
                }
            }
        }

        env.storage()
            .persistent()
            .set(&DataKey::MilestoneEscrow(id), &escrow);
        env.events().publish(
            (symbol_short!("msbreach"), id),
            (remaining, escrow.status),
        );
        remaining
    }

    pub fn get_milestone_escrow(env: Env, id: u32) -> MilestoneEscrow {
        Self::load_milestone(&env, id)
    }

    fn load_milestone(env: &Env, id: u32) -> MilestoneEscrow {
        env.storage()
            .persistent()
            .get(&DataKey::MilestoneEscrow(id))
            .unwrap_or_else(|| panic_with_error!(env, Error::NotFound))
    }

    fn pay_token(env: &Env, token_addr: &Address, to: &Address, amount: i128) {
        let me = env.current_contract_address();
        env.authorize_as_current_contract(vec![
            env,
            InvokerContractAuthEntry::Contract(SubContractInvocation {
                context: ContractContext {
                    contract: token_addr.clone(),
                    fn_name: symbol_short!("transfer"),
                    args: (me.clone(), to.clone(), amount).into_val(env),
                },
                sub_invocations: vec![env],
            }),
        ]);
        token::Client::new(env, token_addr).transfer(&me, to, &amount);
    }

    fn load(env: &Env, id: u32) -> Escrow {
        env.storage()
            .persistent()
            .get(&DataKey::Escrow(id))
            .unwrap_or_else(|| panic_with_error!(env, Error::NotFound))
    }

    fn require_open(env: &Env, e: &Escrow) {
        match e.status {
            Status::Open => {}
            Status::Disputed => panic_with_error!(env, Error::Disputed),
            _ => panic_with_error!(env, Error::NotOpen),
        }
    }

    /// Pay out from the contract. The contract pre-authorizes the token
    /// `transfer` sub-invocation via `authorize_as_current_contract`.
    fn pay(env: &Env, e: &Escrow, to: &Address) {
        let me = env.current_contract_address();
        env.authorize_as_current_contract(vec![
            env,
            InvokerContractAuthEntry::Contract(SubContractInvocation {
                context: ContractContext {
                    contract: e.token.clone(),
                    fn_name: symbol_short!("transfer"),
                    args: (me.clone(), to.clone(), e.amount).into_val(env),
                },
                sub_invocations: vec![env],
            }),
        ]);
        token::Client::new(env, &e.token).transfer(&me, to, &e.amount);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger};

    struct Ctx<'a> {
        env: Env,
        c: EscrowContractClient<'a>,
        tok: token::Client<'a>,
        buyer: Address,
        seller: Address,
        insp: Address,
        id: u32,
    }

    fn setup<'a>(threshold: u32) -> Ctx<'a> {
        let env = Env::default();
        env.mock_all_auths();
        let issuer = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(issuer);
        let tok_addr = sac.address();
        let buyer = Address::generate(&env);
        let seller = Address::generate(&env);
        let insp = Address::generate(&env);
        token::StellarAssetClient::new(&env, &tok_addr).mint(&buyer, &1_000);
        let c = EscrowContractClient::new(&env, &env.register(EscrowContract, ()));
        let tok = token::Client::new(&env, &tok_addr);
        let id = c.create_escrow(&buyer, &seller, &insp, &tok_addr, &600, &threshold, &100, &50);
        Ctx {
            env,
            c,
            tok,
            buyer,
            seller,
            insp,
            id,
        }
    }

    fn advance(env: &Env, ledgers: u32) {
        let s = env.ledger().sequence();
        env.ledger().set_sequence_number(s + ledgers);
    }

    #[test]
    fn funds_locked_then_released_on_threshold() {
        let x = setup(3);
        assert_eq!(x.tok.balance(&x.c.address), 600);
        assert_eq!(x.tok.balance(&x.buyer), 400);
        x.c.approve_release(&x.id, &x.buyer);
        x.c.approve_release(&x.id, &x.seller);
        assert_eq!(x.c.get_escrow(&x.id).status, Status::Open);
        x.c.approve_release(&x.id, &x.insp);
        assert_eq!(x.c.get_escrow(&x.id).status, Status::Released);
        assert_eq!(x.tok.balance(&x.seller), 600);
        assert_eq!(x.tok.balance(&x.c.address), 0);
    }

    #[test]
    fn two_of_three_still_needs_inspector() {
        let x = setup(2);
        x.c.approve_release(&x.id, &x.buyer);
        x.c.approve_release(&x.id, &x.seller);
        assert_eq!(x.c.get_escrow(&x.id).status, Status::Open);
        x.c.approve_release(&x.id, &x.insp);
        assert_eq!(x.tok.balance(&x.seller), 600);
    }

    #[test]
    fn timeout_refunds_buyer_without_inspector() {
        let x = setup(2);
        x.c.approve_release(&x.id, &x.buyer);
        x.c.approve_release(&x.id, &x.seller);
        assert!(x.c.try_refund(&x.id).is_err());
        advance(&x.env, 101);
        assert!(x.c.try_approve_release(&x.id, &x.insp).is_err());
        x.c.refund(&x.id);
        assert_eq!(x.tok.balance(&x.buyer), 1_000);
        assert_eq!(x.c.get_escrow(&x.id).status, Status::Refunded);
        assert!(x.c.try_refund(&x.id).is_err());
    }

    #[test]
    fn dispute_blocks_release_and_inspector_resolves() {
        let x = setup(2);
        x.c.raise_dispute(&x.id, &x.seller);
        assert!(x.c.try_approve_release(&x.id, &x.buyer).is_err());
        x.c.resolve_dispute(&x.id, &x.insp, &true);
        assert_eq!(x.tok.balance(&x.seller), 600);
    }

    #[test]
    fn unresolved_dispute_times_out_to_buyer() {
        let x = setup(2);
        x.c.raise_dispute(&x.id, &x.buyer);
        assert!(x.c.try_refund(&x.id).is_err());
        advance(&x.env, 51);
        assert!(x.c.try_resolve_dispute(&x.id, &x.insp, &true).is_err());
        x.c.refund(&x.id);
        assert_eq!(x.tok.balance(&x.buyer), 1_000);
    }

    #[test]
    fn rejects_outsiders_duplicates_and_bad_input() {
        let x = setup(2);
        let stranger = Address::generate(&x.env);
        assert!(x.c.try_approve_release(&x.id, &stranger).is_err());
        assert!(x.c.try_raise_dispute(&x.id, &x.insp).is_err());
        x.c.approve_release(&x.id, &x.buyer);
        assert!(x.c.try_approve_release(&x.id, &x.buyer).is_err());
        let t = x.tok.address.clone();
        assert!(x.c.try_create_escrow(&x.buyer, &x.seller, &x.insp, &t, &0, &2, &10, &10).is_err());
        assert!(x.c.try_create_escrow(&x.buyer, &x.seller, &x.insp, &t, &1, &1, &10, &10).is_err());
        assert!(x.c.try_create_escrow(&x.buyer, &x.buyer, &x.insp, &t, &1, &2, &10, &10).is_err());
        assert!(x.c.try_get_escrow(&99).is_err());
    }
}

#[cfg(test)]
mod milestone_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use soroban_sdk::{
        contract, contractimpl,
        testutils::{Address as _, Ledger as _},
        BytesN, Env,
    };

    /// Minimal isolated mock of `EmergencyLiquidationVault`'s breach receiver,
    /// preserving constructor isolation between `escrow` and `emergency-liquidation`.
    #[contract]
    struct MockLiquidationVault;

    #[contractimpl]
    impl MockLiquidationVault {
        pub fn absorb_escrow_breach(
            env: Env,
            escrow_contract: Address,
            milestone_escrow_id: u32,
            _token: Address,
            amount: i128,
        ) {
            escrow_contract.require_auth();
            env.storage()
                .instance()
                .set(&symbol_short!("breach"), &(milestone_escrow_id, amount));
        }

        pub fn last_breach(env: Env) -> (u32, i128) {
            env.storage()
                .instance()
                .get(&symbol_short!("breach"))
                .unwrap()
        }
    }

    fn sign_attestation(
        env: &Env,
        sk: &SigningKey,
        oracle: &Address,
        att: &MilestoneAttestation,
    ) -> InspectorSignature {
        let msg = oracle_verifier::signing_message(env, att);
        let mut msg_bytes = [0u8; 32];
        msg.copy_into_slice(&mut msg_bytes);
        let sig = sk.sign(&msg_bytes);
        InspectorSignature {
            oracle: oracle.clone(),
            signature: BytesN::from_array(env, &sig.to_bytes()),
        }
    }

    fn make_inspector(env: &Env, seed: u8) -> (InspectorOracle, SigningKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk = BytesN::from_array(env, &sk.verifying_key().to_bytes());
        let oracle = InspectorOracle {
            oracle: Address::generate(env),
            public_key: pk,
        };
        (oracle, sk)
    }

    #[test]
    fn partial_drawdown_retainage_holdback_and_final_release() {
        let env = Env::default();
        env.mock_all_auths();

        let issuer = Address::generate(&env);
        let tok_addr = env.register_stellar_asset_contract_v2(issuer).address();
        let sac = token::StellarAssetClient::new(&env, &tok_addr);
        let tok = token::Client::new(&env, &tok_addr);

        let funder = Address::generate(&env);
        let developer = Address::generate(&env);
        let inv1 = Address::generate(&env);
        let inv2 = Address::generate(&env);
        sac.mint(&funder, &100_000);

        let (insp1, sk1) = make_inspector(&env, 1);
        let (insp2, sk2) = make_inspector(&env, 2);
        let (insp3, sk3) = make_inspector(&env, 3);

        let escrow_id = env.register(EscrowContract, ());
        let client = EscrowContractClient::new(&env, &escrow_id);

        // 3 ordered milestones: 30_000, 40_000, 30_000 (total 100_000), 10% (1_000 bps) retainage.
        let id = client.create_milestone_escrow(
            &funder,
            &developer,
            &tok_addr,
            &vec![&env, 30_000, 40_000, 30_000],
            &vec![&env, 100, 200, 300],
            &1_000,
            &vec![&env, insp1.clone(), insp2.clone(), insp3.clone()],
            &2, // 2-of-3 inspector oracle quorum
            &vec![
                &env,
                InvestorShare {
                    investor: inv1,
                    contribution: 60_000,
                },
                InvestorShare {
                    investor: inv2,
                    contribution: 40_000,
                },
            ],
            &BreachFallback::ProRataRefund,
            &None,
        );

        // Milestone 0 drawdown with 2-of-3 signatures (insp1 + insp2):
        // payout = 27_000, retained = 3_000.
        let att0 = MilestoneAttestation {
            escrow_id: id,
            milestone_index: 0,
            approved: true,
            inspection_report_hash: BytesN::from_array(&env, &[0xA0; 32]),
            nonce: 1,
        };
        let sigs0 = vec![
            &env,
            sign_attestation(&env, &sk1, &insp1.oracle, &att0),
            sign_attestation(&env, &sk2, &insp2.oracle, &att0),
        ];
        let (p0, r0) = client.drawdown_milestone(&id, &att0, &sigs0);
        assert_eq!((p0, r0), (27_000, 0));
        assert_eq!(tok.balance(&developer), 27_000);
        assert_eq!(client.get_milestone_escrow(&id).retainage_held, 3_000);

        // Out-of-order drawdown (attempting milestone 2 before milestone 1) must fail.
        let att_oos = MilestoneAttestation {
            escrow_id: id,
            milestone_index: 2,
            approved: true,
            inspection_report_hash: BytesN::from_array(&env, &[0xA2; 32]),
            nonce: 2,
        };
        let sigs_oos = vec![
            &env,
            sign_attestation(&env, &sk1, &insp1.oracle, &att_oos),
            sign_attestation(&env, &sk3, &insp3.oracle, &att_oos),
        ];
        assert!(client.try_drawdown_milestone(&id, &att_oos, &sigs_oos).is_err());

        // Milestone 1 drawdown (insp2 + insp3): payout = 36_000, retained = 4_000 (total retained = 7_000).
        let att1 = MilestoneAttestation {
            escrow_id: id,
            milestone_index: 1,
            approved: true,
            inspection_report_hash: BytesN::from_array(&env, &[0xA1; 32]),
            nonce: 2,
        };
        let sigs1 = vec![
            &env,
            sign_attestation(&env, &sk2, &insp2.oracle, &att1),
            sign_attestation(&env, &sk3, &insp3.oracle, &att1),
        ];
        let (p1, r1) = client.drawdown_milestone(&id, &att1, &sigs1);
        assert_eq!((p1, r1), (36_000, 0));
        assert_eq!(client.get_milestone_escrow(&id).retainage_held, 7_000);

        // Final milestone 2 drawdown: payout = 27_000 + ALL retainage (3_000 + 4_000 + 3_000 = 10_000)!
        let att2 = MilestoneAttestation {
            escrow_id: id,
            milestone_index: 2,
            approved: true,
            inspection_report_hash: BytesN::from_array(&env, &[0xA2; 32]),
            nonce: 3,
        };
        let sigs2 = vec![
            &env,
            sign_attestation(&env, &sk1, &insp1.oracle, &att2),
            sign_attestation(&env, &sk3, &insp3.oracle, &att2),
        ];
        let (p2, r2) = client.drawdown_milestone(&id, &att2, &sigs2);
        assert_eq!((p2, r2), (27_000, 10_000));
        assert_eq!(tok.balance(&developer), 100_000);
        assert_eq!(tok.balance(&escrow_id), 0);
        let state = client.get_milestone_escrow(&id);
        assert_eq!(state.status, MilestoneEscrowStatus::Completed);
        assert_eq!(state.retainage_held, 0);
    }

    #[test]
    fn inspector_disagreement_blocks_drawdown() {
        let env = Env::default();
        env.mock_all_auths();

        let issuer = Address::generate(&env);
        let tok_addr = env.register_stellar_asset_contract_v2(issuer.clone()).address();
        token::StellarAssetClient::new(&env, &tok_addr).mint(&issuer, &50_000);

        let developer = Address::generate(&env);
        let (insp1, sk1) = make_inspector(&env, 10);
        let (insp2, sk2) = make_inspector(&env, 11);
        let (insp3, _sk3) = make_inspector(&env, 12);

        let client = EscrowContractClient::new(&env, &env.register(EscrowContract, ()));
        let id = client.create_milestone_escrow(
            &issuer,
            &developer,
            &tok_addr,
            &vec![&env, 50_000],
            &vec![&env, 100],
            &500,
            &vec![&env, insp1.clone(), insp2.clone(), insp3.clone()],
            &2,
            &vec![
                &env,
                InvestorShare {
                    investor: issuer.clone(),
                    contribution: 50_000,
                },
            ],
            &BreachFallback::ProRataRefund,
            &None,
        );

        // Only 1 inspector approves (below 2-of-3 quorum) -> rejected!
        let att_approve = MilestoneAttestation {
            escrow_id: id,
            milestone_index: 0,
            approved: true,
            inspection_report_hash: BytesN::from_array(&env, &[0x11; 32]),
            nonce: 1,
        };
        let one_sig = vec![&env, sign_attestation(&env, &sk1, &insp1.oracle, &att_approve)];
        assert!(client
            .try_drawdown_milestone(&id, &att_approve, &one_sig)
            .is_err());

        // 2-of-3 inspectors sign `approved: false` (explicit rejection) -> blocked!
        let att_reject = MilestoneAttestation {
            escrow_id: id,
            milestone_index: 0,
            approved: false,
            inspection_report_hash: BytesN::from_array(&env, &[0x22; 32]),
            nonce: 2,
        };
        let reject_sigs = vec![
            &env,
            sign_attestation(&env, &sk1, &insp1.oracle, &att_reject),
            sign_attestation(&env, &sk2, &insp2.oracle, &att_reject),
        ];
        assert!(client
            .try_drawdown_milestone(&id, &att_reject, &reject_sigs)
            .is_err());
    }

    #[test]
    fn deadline_breach_routes_remaining_and_retainage_to_liquidation_vault() {
        let env = Env::default();
        env.mock_all_auths();

        let issuer = Address::generate(&env);
        let tok_addr = env.register_stellar_asset_contract_v2(issuer).address();
        let sac = token::StellarAssetClient::new(&env, &tok_addr);
        let tok = token::Client::new(&env, &tok_addr);

        let funder = Address::generate(&env);
        let developer = Address::generate(&env);
        sac.mint(&funder, &100_000);

        let vault_id = env.register(MockLiquidationVault, ());
        let vault_client = MockLiquidationVaultClient::new(&env, &vault_id);

        let (insp1, sk1) = make_inspector(&env, 21);
        let (insp2, sk2) = make_inspector(&env, 22);

        let escrow_id = env.register(EscrowContract, ());
        let client = EscrowContractClient::new(&env, &escrow_id);

        let id = client.create_milestone_escrow(
            &funder,
            &developer,
            &tok_addr,
            &vec![&env, 40_000, 60_000],
            &vec![&env, 100, 200],
            &1_000, // 10% retainage
            &vec![&env, insp1.clone(), insp2.clone()],
            &2,
            &vec![
                &env,
                InvestorShare {
                    investor: funder.clone(),
                    contribution: 100_000,
                },
            ],
            &BreachFallback::EmergencyLiquidation,
            &Some(vault_id.clone()),
        );

        // Complete milestone 0: developer receives 36_000, 4_000 held as retainage.
        let att0 = MilestoneAttestation {
            escrow_id: id,
            milestone_index: 0,
            approved: true,
            inspection_report_hash: BytesN::from_array(&env, &[0x33; 32]),
            nonce: 1,
        };
        let sigs0 = vec![
            &env,
            sign_attestation(&env, &sk1, &insp1.oracle, &att0),
            sign_attestation(&env, &sk2, &insp2.oracle, &att0),
        ];
        client.drawdown_milestone(&id, &att0, &sigs0);

        // Triggering breach before milestone 1 deadline (200) must fail.
        assert!(client.try_trigger_deadline_breach(&id).is_err());

        // Advance past milestone 1 deadline -> remaining 60_000 + 4_000 retainage = 64_000
        // routed to emergency-liquidation vault!
        env.ledger().set_sequence_number(201);
        let routed = client.trigger_deadline_breach(&id);
        assert_eq!(routed, 64_000);
        assert_eq!(tok.balance(&vault_id), 64_000);
        assert_eq!(tok.balance(&escrow_id), 0);
        assert_eq!(vault_client.last_breach(), (id, 64_000));
        assert_eq!(
            client.get_milestone_escrow(&id).status,
            MilestoneEscrowStatus::Liquidated
        );
    }

    #[test]
    fn deadline_breach_pro_rata_refunds_investors() {
        let env = Env::default();
        env.mock_all_auths();

        let issuer = Address::generate(&env);
        let tok_addr = env.register_stellar_asset_contract_v2(issuer).address();
        let sac = token::StellarAssetClient::new(&env, &tok_addr);
        let tok = token::Client::new(&env, &tok_addr);

        let funder = Address::generate(&env);
        let developer = Address::generate(&env);
        let inv_a = Address::generate(&env);
        let inv_b = Address::generate(&env);
        sac.mint(&funder, &100_000);

        let (insp1, sk1) = make_inspector(&env, 31);
        let escrow_id = env.register(EscrowContract, ());
        let client = EscrowContractClient::new(&env, &escrow_id);

        let id = client.create_milestone_escrow(
            &funder,
            &developer,
            &tok_addr,
            &vec![&env, 20_000, 80_000],
            &vec![&env, 50, 100],
            &1_000,
            &vec![&env, insp1.clone()],
            &1,
            &vec![
                &env,
                InvestorShare {
                    investor: inv_a.clone(),
                    contribution: 75_000,
                },
                InvestorShare {
                    investor: inv_b.clone(),
                    contribution: 25_000,
                },
            ],
            &BreachFallback::ProRataRefund,
            &None,
        );

        // Milestone 0 succeeds: 18_000 disbursed, 2_000 retained.
        let att0 = MilestoneAttestation {
            escrow_id: id,
            milestone_index: 0,
            approved: true,
            inspection_report_hash: BytesN::from_array(&env, &[0x44; 32]),
            nonce: 1,
        };
        client.drawdown_milestone(
            &id,
            &att0,
            &vec![&env, sign_attestation(&env, &sk1, &insp1.oracle, &att0)],
        );

        // Milestone 1 breaches deadline: 82_000 refunded 75%/25% -> 61_500 and 20_500.
        env.ledger().set_sequence_number(101);
        let refunded = client.trigger_deadline_breach(&id);
        assert_eq!(refunded, 82_000);
        assert_eq!(tok.balance(&inv_a), 61_500);
        assert_eq!(tok.balance(&inv_b), 20_500);
        assert_eq!(tok.balance(&escrow_id), 0);
        assert_eq!(
            client.get_milestone_escrow(&id).status,
            MilestoneEscrowStatus::Refunded
        );
    }
}
